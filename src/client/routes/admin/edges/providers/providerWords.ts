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
 *   accountReadiness(account)     one state, explanation and next step for both pages
 *   kindLine(account)               "Load balancers · 4 locations", "CDN names · 1 zone"
 *   inUseWords(counts)              { value, unit } for "5 +2 spare"
 *   monthlyCost(cost)               managed spend, independently of the guard's currency
 *   capShare(cost)                  the bar under it: share of the monthly limit and its tone (null: no limit)
 *   amount(n)                       monthly amounts to the nearest cent
 *   headerLine(accounts)            "3 accounts · about 64 EUR this month"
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
import { edgesPaths } from '../lib/routes';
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
  locations: readonly LocationLike[];
  hostnamePool?: readonly { state: string }[] | null;
  maxLiveEdges?: number;
  dailyAllocationBudget?: number;
  allocationsToday?: number;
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
    plusTraffic?: boolean;
    edges: number;
    monthly: number;
    atCap: boolean;
  };
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Writes DNS records only: trust and addresses do not apply to it. */
const dnsOnly = (a: AccountLike): boolean => !holdsAddresses(a);

export type NextAction = 'enable' | 'credentials' | 'address';
type Task = { button: string } & (
  | { action: NextAction }
  | { action: 'locations'; locationId?: string }
  | { action: 'settings'; part: 'cost' | 'pool' | 'limits' }
);
interface Readiness {
  pill: Pill;
  line: string;
  next: Task | null;
}

/** Trust belongs to a location. The account flag alone doesn't imply room for a new address. */
export function accountReadiness(a: AccountLike): Readiness {
  if (!a.enabled)
    return {
      pill: { kind: 'muted', label: 'Off' },
      line: dnsOnly(a)
        ? 'Turn on this account to write DNS records.'
        : 'New addresses are paused while existing ones stay in use.',
      next: { action: 'enable', button: 'Turn on' },
    };
  if (a.lastTestError !== null)
    return {
      pill: { kind: 'bad', label: "Can't connect" },
      line: codeLabel(a.lastTestError.replace(/^edge\./, '')) + ' · Check the keys in Settings.',
      next: { action: 'credentials', button: 'Test again' },
    };
  if (a.lastTestOkAt === null)
    return {
      pill: { kind: 'warn', label: 'Not tested' },
      line: 'Check that the provider accepts the stored keys.',
      next: { action: 'credentials', button: 'Test credentials' },
    };
  if (dnsOnly(a))
    return {
      pill: { kind: 'ok', label: 'Connected' },
      line: 'Writes DNS records for other accounts.',
      next: null,
    };
  if (a.cost?.spend.atCap)
    return {
      pill: { kind: 'warn', label: 'At its limit' },
      line: 'The monthly estimate leaves no room for new addresses.',
      next: { action: 'settings', part: 'cost', button: 'Review limit' },
    };
  const zone = EDGE_PROVIDER_META[a.provider].layer === 'l7';
  const place = zone ? 'zone' : 'location';
  const enabled = a.locations.filter((l) => l.enabled);
  const locations = {
    action: 'locations',
    button: zone ? 'View zones' : 'View locations',
  } as const;
  if (!enabled.length)
    return {
      pill: {
        kind: 'warn',
        label: a.locations.length ? 'All off' : zone ? 'No zone' : 'No location',
      },
      line: a.locations.length
        ? `Turn on a ${place} to make addresses.`
        : `Add a ${place} before making a test address.`,
      next: locations,
    };
  if (
    EDGE_PROVIDER_META[a.provider].hostnamePool &&
    a.hostnamePool &&
    !a.hostnamePool.some((h) => h.state === 'free')
  )
    return {
      pill: { kind: 'warn', label: 'No free names' },
      line: 'Add a hostname under a zone on this account.',
      next: { action: 'settings', part: 'pool', button: 'Edit hostnames' },
    };
  if (a.dailyAllocationBudget && (a.allocationsToday ?? 0) >= a.dailyAllocationBudget)
    return {
      pill: { kind: 'warn', label: 'Daily limit' },
      line: 'Wait until tomorrow or review the daily limit.',
      next: { action: 'settings', part: 'limits', button: 'Review limits' },
    };
  if (
    a.maxLiveEdges &&
    a.locations.reduce((sum, l) => sum + (l.liveEdges ?? 0), 0) >= a.maxLiveEdges
  )
    return {
      pill: { kind: 'warn', label: 'At capacity' },
      line: 'The account has reached its address limit.',
      next: { action: 'settings', part: 'limits', button: 'Review limits' },
    };
  const available = enabled.filter(hasRoom);
  const trusted = available.filter((l) => l.qualified);
  const failed = enabled.find((l) => l.checkError);
  if (failed)
    return {
      pill: {
        kind: trusted.length ? 'warn' : 'bad',
        label: trusted.length ? 'Partial' : 'Check failed',
      },
      line: `${failed.label} failed its last check${trusted.length ? ' · ' + plural(trusted.length, 'other ' + place) + ' trusted' : ''}.`,
      next: { ...locations, button: 'Review check', locationId: failed.id },
    };
  if (!available.length)
    return {
      pill: { kind: 'warn', label: 'At capacity' },
      line: `Every enabled ${place} is at its address limit.`,
      next: locations,
    };
  if (trusted.length)
    return {
      pill: { kind: 'ok', label: 'Trusted' },
      line:
        a.locations.length === 1
          ? `Ready to make addresses in ${trusted[0]!.label}.`
          : `${trusted.length} of ${plural(a.locations.length, place)} ready for new addresses.`,
      next: null,
    };
  if (available.every((l) => l.autoQualifyHold))
    return {
      pill: { kind: 'warn', label: 'Trust removed' },
      line: `Review the ${place} before restoring trust by hand.`,
      next: { ...locations, button: 'Review trust', locationId: available[0]!.id },
    };
  return {
    pill: { kind: 'warn', label: 'Not trusted' },
    line: 'Use it on a node: its first address is tested, and passing makes it trusted (charges may apply).',
    next: { action: 'address', button: 'Use on a node' },
  };
}

export function taskHref(id: string, task: Task) {
  if (task.action === 'settings')
    return edgesPaths.provider(id, { tab: 'settings', part: task.part });
  if (task.action === 'locations') {
    const href = edgesPaths.provider(id, { tab: 'locations' });
    return task.locationId ? `${href}&location=${encodeURIComponent(task.locationId)}` : href;
  }
  return null;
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
  if (!c) return { value: 'Unknown' };
  return c.standby > 0
    ? { value: String(c.published), unit: `+${c.standby} spare` }
    : { value: String(c.published) };
}

export function amount(n: number): string {
  return String(Number(n.toFixed(2)));
}

/** A hard limit only considers its own currency. Never use that number for total spend. */
export function monthlyCost(cost: CostLike | null | undefined) {
  if (!cost)
    return {
      title: 'Monthly cost unknown',
      value: 'Unknown',
      detail: 'Estimate unavailable.',
      limit: 'Monthly limit unknown',
      warning: true,
    };
  const { spend, currency, monthlyCap } = cost;
  const limit =
    monthlyCap === null
      ? 'No monthly limit'
      : currency
        ? `Monthly limit ${amount(monthlyCap)} ${currency}`
        : 'Monthly limit unknown';
  // A free address without a currency contributes no totals row.
  const subtotal = spend.totals.map((t) => `${amount(t.monthly)} ${t.currency}`).join(' + ') || '0';
  const traffic = spend.plusTraffic ? ' Traffic may cost extra.' : '';
  if (spend.unpriced > 0) {
    const partial = spend.edges > spend.unpriced;
    const missing = `${plural(spend.unpriced, 'address', 'addresses')} ${spend.unpriced === 1 ? 'has' : 'have'} no price.`;
    return {
      title: partial ? 'Monthly cost · Partially priced' : 'Monthly cost unknown',
      value: partial ? 'Partially priced' : 'Unknown',
      detail: `${partial ? `Known cost ${subtotal}. ` : ''}${missing}${traffic}`,
      limit,
      warning: true,
    };
  }
  return {
    title: `Estimated monthly cost · ${subtotal}`,
    value: subtotal,
    detail:
      spend.edges === 0
        ? 'No managed addresses.'
        : `${plural(spend.edges, 'managed address', 'managed addresses')}.${traffic}`,
    limit,
    warning: spend.atCap,
  };
}

export function credentialStatus(a: AccountLike) {
  return a.lastTestError !== null ? 'Test failed' : a.lastTestOkAt ? 'Verified' : 'Not tested';
}

function hasRoom(l: LocationLike) {
  return (
    l.enabled && !l.checkError && (l.maxLiveEdges == null || (l.liveEdges ?? 0) < l.maxLiveEdges)
  );
}

/** Local readiness stays visible when credentials, a cap or a pool block the account. */
export function locationStatus(a: AccountLike) {
  if (dnsOnly(a)) return 'DNS only';
  const noun = EDGE_PROVIDER_META[a.provider].layer === 'l7' ? 'zone' : 'location';
  const live = a.locations.filter(hasRoom);
  if (!live.length) return `No eligible ${noun}`;
  const trusted = live.filter((l) => l.qualified);
  if (a.locations.length === 1) return locationPill(live[0]!).label;
  return `${trusted.length} of ${plural(a.locations.length, noun)} trusted with room`;
}

export function dailyUsage(a: { allocationsToday: number; dailyAllocationBudget: number }) {
  return a.dailyAllocationBudget > 0
    ? `${a.allocationsToday} of ${a.dailyAllocationBudget}`
    : `${a.allocationsToday} · No daily limit`;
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
  const unpriced = accounts.reduce((n, a) => n + (a.cost?.spend.unpriced ?? 0), 0);
  return [
    count,
    money.length ? `Known monthly cost · ${money.join(' and ')}` : null,
    unpriced ? `${plural(unpriced, 'unpriced address', 'unpriced addresses')}` : null,
  ]
    .filter(Boolean)
    .join(' · ');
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
  maxLiveEdges?: number | null;
  liveEdges?: number;
}

export function accountProblems(a: AccountLike): AccountProblem[] {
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
      fact: 'Review the monthly estimate and limit before adding addresses.',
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
        button: 'Review check',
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
  const used = c;
  if (!used) parts.push('Usage unavailable');
  else if (used.published + used.standby + used.draining === 0) parts.push('Nothing in use');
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
