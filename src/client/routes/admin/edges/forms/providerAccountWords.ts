/**
 * Add a provider account (./ProviderAccountDialog.svelte): its steps and words
 * (pure; unit-tested in providerAccountWords.test.ts).
 *
 *   Provider        which provider, as cards grouped by what the account does
 *   Connect         a name and the keys; Connect asks the provider what they
 *                   reach, and nothing is saved yet
 *   First location  optional: where its first addresses live; limits, options
 *                   and the optional placement under Advanced; then the
 *                   account is added and its keys tested
 *
 * Exports:
 *   AccountStep, accountSteps(state)   the rail with the done steps' summaries
 *   ACCOUNT_WORDS
 *   providerCardHint(meta, unfit)      the one line under a provider's name
 *   regionCountry(provider, regionId)  the country a region id names, where the provider's ids say it
 */
import { DEFAULT_MODE_SETUP, type BackendSetupView } from '@shared/contracts/servers';
import type { EdgeLayer, EdgeProviderId } from '../../../../../shared/contracts/edges';
import { COUNTRY_CODES } from '@client/lib/countries';
import type { StepDialogStep } from '../../servers/ui/parts';

/** Before a node is planned, setup's modes are an ordering hint only. */
export function setupLayers(
  modes: string | null,
  saved?: Pick<BackendSetupView, 'modes'>,
): EdgeLayer[] {
  const selected = new Set(modes?.split(','));
  const shapes = saved?.modes.length
    ? saved.modes
    : DEFAULT_MODE_SETUP.filter((m) => selected.has(m.slug));
  return (['l4', 'l7'] as const).filter((layer) =>
    shapes.some((m) => m.shape.fronting === 'edge-' + layer),
  );
}

export type AccountStep = 'provider' | 'connect' | 'location';

export interface AccountStepState {
  providerLabel: string;
  name: string;
  /** The provider answered Connect. */
  connected: boolean;
  /** A CDN's place is a zone, a load balancer's a location. */
  placeWord: 'zone' | 'location';
}

/** The rail: Provider, Connect, First location (or zone), each with its summary once done. */
export function accountSteps(s: AccountStepState): StepDialogStep[] {
  return [
    { id: 'provider', title: 'Provider', summary: s.providerLabel },
    {
      id: 'connect',
      title: 'Connect',
      ...(s.connected
        ? { summary: s.name.trim() ? `${s.name.trim()} · connected` : 'connected' }
        : {}),
    },
    {
      id: 'location',
      title: s.placeWord === 'zone' ? 'First zone' : 'First location',
      note: 'optional',
    },
  ];
}

export const ACCOUNT_WORDS = {
  title: 'New provider account',
  railNote: 'Keys are stored write-only. FCP never shows them again.',
  provider: {
    heading: 'What do you need to do?',
    lead: 'Choose a provider to check its credentials. This creates no addresses.',
    groups: {
      l4: 'Forward connections by IP',
      l7: 'Serve web traffic by name',
      dns: 'Manage DNS records',
    },
    cantCarry: "Can't carry this node's transports",
    needsDns: 'Needs a DNS account',
  },
  connect: {
    heading: (provider: string) => `Connect ${provider}`,
    lead: 'Check what the keys can access. This step saves nothing.',
    name: 'Account name',
    namePlaceholder: 'Main account',
    nameHelp: 'Only admins see it.',
    connect: 'Connect',
    connecting: 'Connecting',
    asking: (provider: string) => `Asking ${provider} what these keys reach.`,
    refused: 'The provider refused these keys. Check them and connect again.',
    nothingSaved: 'Nothing was saved.',
    dnsFirst: 'Add a DNS account first',
    needsName: 'Give the account a name.',
    nameTaken: 'Another account already has this name.',
    enter: (what: string) => `Enter the ${what}.`,
  },
  location: {
    heading: (place: 'zone' | 'location') =>
      place === 'zone' ? 'A first zone' : 'A first location',
    lead: (place: 'zone' | 'location') =>
      `Optional. Choose a ${place} now or later when you front a node.`,
    connected: 'Provider responded',
    seen: (n: number) => (n === 0 ? 'none' : `${n}`),
    connectAgain: 'Refresh list',
    advanced: 'Advanced',
    advancedHint: 'address limits and options',
    maxLive: 'Addresses at most',
    maxLiveHelp: 'FCP makes no more addresses than this in the account.',
    perDay: 'New addresses a day',
    perDayHelp: 'A daily cap, so a wave of blocks cannot run up a bill.',
    priority: 'Priority',
    priorityHelp: 'Lower numbers are tried first.',
    stillNeeded: (list: string) => `Still needed: ${list}.`,
    add: 'Add account and verify',
    adding: 'Adding and testing',
    testAgain: 'Test again',
    testing: 'Testing',
    continueAnyway: 'Finish later',
    savedNotTested: 'Retry the test now or finish later from the account’s Settings.',
    untrustedNote:
      'Saving verifies the keys. The first address must pass an app test before members use it.',
    regionNear: (country: string | null) =>
      country
        ? `The node is in ${country}. A region close to it keeps the extra hop short.`
        : 'A region close to the node keeps the extra hop short.',
  },
} as const;

/** The line under a provider's name on its card. */
export function providerCardHint(
  meta: { role: 'edge' | 'dns'; layer: 'l4' | 'l7' },
  unfit: boolean,
): string {
  if (unfit) return ACCOUNT_WORDS.provider.cantCarry;
  if (meta.role === 'dns') return 'Holds the names FCP writes for CDN addresses.';
  if (meta.layer === 'l4') return 'Forwards connections to the node by address.';
  return 'Fronts WebSocket and HTTP transports by name.';
}

/**
 * The country a provider's region id names, only where that provider's ids
 * start with a country code ("de-fra1", "fr-par-1"); null otherwise, so a
 * region never shows a wrong flag.
 */
export function regionCountry(provider: EdgeProviderId | string, regionId: string): string | null {
  if (provider !== 'upcloud' && provider !== 'scaleway') return null;
  const m = /^([a-z]{2})-[a-z]{3}/i.exec(regionId.trim());
  if (!m) return null;
  const raw = m[1]!.toUpperCase();
  const cc = raw === 'UK' ? 'GB' : raw;
  return COUNTRY_CODES.includes(cc) ? cc : null;
}
