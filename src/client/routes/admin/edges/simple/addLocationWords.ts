/**
 * The pure half of "Add a location" (AddLocationDialog.svelte): a guided flow
 * from a node's page that adds one provider location to the node's set.
 *
 *   1. Account    the enabled accounts that front traffic, as cards: the ones
 *                 that can front this node first (a load balancer never fronts
 *                 a WebSocket node), each with whether it is trusted and how
 *                 many places it offers this node.
 *   2. Location   that account's places only: its locations that carry one of
 *                 the node's transports, then the regions its key reaches that
 *                 are no location yet, then "New location" (the form).
 *   3. Review     what the add makes and what happens next, in plain words.
 *   4. Progress   the run (new addresses, tested before members get them), and
 *                 which countries the location is meant for.
 *
 * Everything here reads the node's provider set (`ProviderSetView`) and the
 * account list; nothing is fetched or written.
 */
import { EDGE_PROVIDER_META, accountFronts, frontsNode } from '@client/lib/edgeProviderMeta';
import type { EdgeProviderId, ProviderSetView } from '@shared/contracts/edges';
import type { PillKind, StepDialogStep } from '../../servers/ui/parts';
import { providerLabel } from '../lib/format';

export type AddLocationStep = 'account' | 'place' | 'review' | 'run';
export const ADD_LOCATION_STEPS: readonly AddLocationStep[] = ['account', 'place', 'review', 'run'];

/** What the flow reads of an account (EdgeProviderAccountAdmin). */
export interface AccountLike {
  id: string;
  name: string;
  provider: EdgeProviderId;
  enabled: boolean;
  frontsTraffic?: boolean;
  lastTestOkAt: string | null;
  lastTestError: string | null;
  locations: ReadonlyArray<{ id: string; label: string; qualified: boolean; enabled: boolean }>;
}

export type ViewLike = Pick<ProviderSetView, 'websocketNode' | 'picks' | 'available' | 'regions'>;

export interface AccountChoice {
  id: string;
  name: string;
  provider: EdgeProviderId;
  /** "Load balancer", "CDN". */
  kind: string;
  /** It can be picked: it can front this node and its credentials did not fail. */
  pickable: boolean;
  pill: { kind: PillKind; label: string };
  /** One line under the name: what it offers this node, or why it cannot be picked. */
  line: string;
  /** Places it offers this node now (locations that carry a transport + regions). */
  places: number;
}

const kindOf = (provider: EdgeProviderId): string =>
  EDGE_PROVIDER_META[provider]?.layer === 'l7' ? 'CDN' : 'Load balancer';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Names joined for a sentence: "A", "A and B", "A, B and C". */
export function joinNames(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? '';
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/**
 * The accounts offered on step 1, pickable first (in the list's own order
 * otherwise). Disabled accounts and DNS-only accounts are left out: they make
 * no address. An account already used by the node is still offered: it may
 * have another place.
 */
export function accountChoices(view: ViewLike, accounts: readonly AccountLike[]): AccountChoice[] {
  const out = accounts
    .filter((a) => a.enabled && accountFronts(a))
    .map((a): AccountChoice => {
      const kind = kindOf(a.provider);
      const base = { id: a.id, name: a.name, provider: a.provider, kind };
      if (!frontsNode(a.provider, view.websocketNode))
        return {
          ...base,
          pickable: false,
          places: 0,
          pill: { kind: 'muted', label: "Can't front this node" },
          line: 'A load balancer cannot carry a WebSocket node, only a CDN can.',
        };
      if (a.lastTestError && !a.lastTestOkAt)
        return {
          ...base,
          pickable: false,
          places: 0,
          pill: { kind: 'bad', label: 'Credentials failed' },
          line: 'Fix its credentials on the account page first.',
        };
      const ready = view.available.filter((x) => x.accountId === a.id).length;
      const regions = view.regions.filter((x) => x.accountId === a.id).length;
      const used = view.picks.filter((p) => p.accountId === a.id).map((p) => p.label);
      const places = ready + regions;
      const trusted = a.locations.some((l) => l.enabled && l.qualified);
      const offer =
        places > 0
          ? `${plural(places, 'place')} to pick`
          : EDGE_PROVIDER_META[a.provider]?.layer === 'l7'
            ? 'No zone yet, so you add one next'
            : 'No location yet, so you add one next';
      return {
        ...base,
        pickable: true,
        places,
        pill: trusted
          ? { kind: 'ok', label: 'Trusted' }
          : { kind: 'warn', label: 'Not trusted yet' },
        line: used.length > 0 ? `Used here: ${joinNames(used)} · ${offer}.` : `${offer}.`,
      };
    });
  return [...out.filter((c) => c.pickable), ...out.filter((c) => !c.pickable)];
}

export interface PlaceChoices {
  /** Locations of the account that carry at least one of the node's transports. */
  locations: ProviderSetView['available'];
  /** Regions its key reaches that are no location yet (picking one makes the location). */
  regions: ProviderSetView['regions'];
}

/** Step 2's lists, for one account. */
export function placeChoices(view: ViewLike, accountId: string): PlaceChoices {
  return {
    locations: view.available.filter((x) => x.accountId === accountId),
    regions: view.regions.filter((x) => x.accountId === accountId),
  };
}

/** The one place to pick for you: an account with exactly one location and no region. */
export function onlyPlace(choices: PlaceChoices): string | null {
  return choices.locations.length === 1 && choices.regions.length === 0
    ? choices.locations[0]!.locationId
    : null;
}

/** What the review says about the picked location. */
export interface ReviewLike {
  label: string;
  accountName: string;
  provider: string;
  qualified: boolean;
  /** The node's transports it carries (keys); empty when not known yet (a location just made). */
  carries: readonly string[];
}

export interface ReviewWords {
  makes: string;
  next: string;
  trust: { kind: PillKind; label: string; line: string };
  options: string;
}

export function reviewWords(
  r: ReviewLike,
  nameOf: (key: string) => string = (k) => k,
): ReviewWords {
  const names = r.carries.map(nameOf);
  return {
    makes:
      names.length > 0
        ? `New addresses for ${joinNames(names)} at ${r.label} (${r.accountName}, ${providerLabel(r.provider)}).`
        : `New addresses at ${r.label} (${r.accountName}, ${providerLabel(r.provider)}).`,
    next: 'FCP makes them and tests them from each checked country. Members get them only after the tests pass.',
    trust: r.qualified
      ? { kind: 'ok', label: 'Trusted', line: 'This location is trusted already.' }
      : {
          kind: 'warn',
          label: 'Not trusted yet',
          line: 'Its first address is tested, then you review it before members get it, which makes the location trusted.',
        },
    options: "Built with the location's defaults. You can change them later under Locations.",
  };
}

/** The rail: each done step keeps what was chosen. */
export function addLocationSteps(
  summaries: Partial<Record<AddLocationStep, string | null | undefined>>,
): StepDialogStep[] {
  const title: Record<AddLocationStep, string> = {
    account: 'Account',
    place: 'Location',
    review: 'Review',
    run: 'Progress',
  };
  return ADD_LOCATION_STEPS.map((id) => ({
    id,
    title: title[id],
    ...(summaries[id] ? { summary: summaries[id]! } : {}),
  }));
}

export const ADD_LOCATION_WORDS = {
  title: 'Add a location',
  titleFor: (node: string) => `Add a location to ${node}`,
  railNote: 'Nothing is made until you confirm on Review.',
  account: {
    heading: 'Which provider account?',
    lead: 'The node gets addresses there too. An account at another provider gives members a backup.',
    none: 'No provider account can front traffic yet. Add one first.',
    addAccount: 'Add a provider account',
    cannotUse: 'The new account cannot be used here yet.',
    notFronting: 'It makes DNS records only, so it fronts no node.',
  },
  place: {
    heading: 'Where in it?',
    lead: (account: string) => `The places in ${account} that can carry this node.`,
    locations: 'Its locations',
    regions: 'Regions it reaches, no location yet',
    regionsLead: 'Picking one makes it a location of the account, then you review it here.',
    noneYet: 'No location of this account carries this node yet. Make one below.',
    newLocation: 'New location in this account',
  },
  review: {
    heading: 'Review',
    add: 'Add location',
    adding: 'Adding',
  },
  run: {
    heading: 'Progress',
    saved: 'Saved. The node uses this location from its next run.',
    countriesTitle: 'Which countries should use it first?',
    countriesLine: (codes: readonly string[]) =>
      codes.length > 0
        ? `Meant for ${joinNames(codes)}. Members there get an address here first.`
        : 'Meant for no country in particular. Members anywhere may get it.',
    countriesButton: 'Choose countries',
  },
} as const;
