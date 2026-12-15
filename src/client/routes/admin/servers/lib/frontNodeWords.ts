/**
 * Front a node (../../edges/simple/FrontNodeDialog.svelte): its steps, the
 * Where step's candidates and every sentence it shows (pure; unit-tested in
 * frontNodeWords.test.ts).
 *
 *   Node     which node, and the transports that get an address
 *   Where    the places the addresses can live, the ones that fit first;
 *            each with three hints: how each checked country sees that
 *            place, what one address there costs, and how full it is
 *   Review   one last look, then Front this node
 *   Run      the run's progress (ProtectProgress), which keeps going closed
 *
 * Exports:
 *   FrontStep, frontSteps(summaries)        the rail with the done steps' summaries
 *   frontNote(step)                         "Where, 1 of 3": its place inside Add a node's rail
 *   FRONT_WORDS                             the headings, leads and notes
 *   Candidate, candidateRows(...)           the Where step's cards, sorted
 *   fitChip(candidate)                      "Fits best" / "Fits" / "Not trusted yet" / "Can't use"
 *   costHint(cost), loadHint(live, max), countryHint(grades)
 *   nodeSummary / whereSummary / costSummary   the rail's one-line summaries
 */
import type { EdgeCostView } from '../../../../../shared/contracts/edges';
import type { Tone } from '@client/lib/edgeCodes';
import { money } from '../../edges/lib/planWords';
import type { StepDialogStep, UiTone } from '../ui/parts';
import { loadLevel, toneOfBadge } from '../ui/parts';

export type FrontStep = 'node' | 'where' | 'review' | 'run';

/**
 * Another flow's rail around Front a node (Add a node's Fronts step): its
 * title and steps, this flow's place as the note on the step that holds it.
 */
export interface FrontFrame {
  title: string;
  /** The outer flow's steps, given the note for the step that holds this one. */
  steps: (note: string) => StepDialogStep[];
  /** The outer step that holds this flow. */
  current: string;
  /** A done outer step picked on the rail. */
  onStep?: (id: string) => void;
  /** Back from this flow's first step. */
  onBackOut: () => void;
  /** Once the run has ended well: on to the outer flow's next step. */
  onFinish: () => void;
  /** Its label ("Continue"). */
  finishLabel: string;
}

export const FRONT_STEPS: readonly FrontStep[] = ['node', 'where', 'review', 'run'];

const plural = (n: number, one: string, many: string) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

const FRONT_TITLES: Record<FrontStep, string> = {
  node: 'Node',
  where: 'Where',
  review: 'Review',
  run: 'Run',
};

/** The rail: each step's title, and what was chosen once it is done. */
export function frontSteps(
  summaries: Partial<Record<FrontStep, string | null | undefined>>,
): StepDialogStep[] {
  return FRONT_STEPS.map((id) => ({
    id,
    title: FRONT_TITLES[id],
    ...(summaries[id] ? { summary: summaries[id]! } : {}),
  }));
}

/**
 * Its place as the note on Add a node's Fronts step ("Where, 1 of 3"). The
 * node is picked for it there, so Node is not counted: while it is read, the
 * note says so.
 */
export function frontNote(step: FrontStep): string {
  const inner: readonly FrontStep[] = FRONT_STEPS.filter((s) => s !== 'node');
  const at = inner.indexOf(step);
  return at < 0 ? 'Reading the node' : `${FRONT_TITLES[step]}, ${at + 1} of ${inner.length}`;
}

export const FRONT_WORDS = {
  title: 'Front a node',
  titleFor: (name: string) => `Front ${name}`,
  railNote: 'You’ll review costs before FCP creates any addresses.',
  node: {
    heading: 'Choose a node',
    lead: 'A provider address forwards connections to the node. You can replace that address if it gets blocked.',
    backend: 'Backend',
    pickBackend: 'Choose a backend',
    readAgain: 'Refresh nodes',
    reading: 'Reading',
    looking: 'Looking at the node.',
    gets: (n: number) =>
      n === 1 ? 'This transport gets an address' : 'These transports get an address',
    noneFrontable: 'No transport on this node can be fronted yet.',
    notSupported: (n: number) => `Not supported yet (${n})`,
    notSupportedNote: "A node's transports are set on its backend.",
    openNode: 'Open the node',
    noBackend: {
      title: 'No backend yet',
      body: 'A node to front comes from a backend. Add one first.',
      action: 'Open Nodes',
    },
    noNodes: {
      title: 'This backend has no nodes yet',
      body: 'Add a node, then front it here.',
      action: 'Open Nodes',
    },
    taken: (name: string) =>
      `${name} is fronted already. To give it addresses at another provider or place, add a location on its page.`,
    addLocation: 'Add a location to it',
    missing:
      'That node is not in the list yet. Refresh nodes once it is online, or pick another one.',
    deleting:
      "This node's earlier fronting is still being removed. Front it again once it is gone.",
    publicAddress: 'Public IP address of the node',
    publicAddressLead: 'Use the public IP address that accepts connections from the provider.',
    useAddress: 'Use this address',
    forwardsTo: (address: string) => `New addresses forward to ${address}.`,
    chooseTransports: 'Which transports?',
    chooseLead: (n: number, max: number) =>
      `This node has ${n} transports that can be fronted, and one run fronts up to ${max}. Pick the ones members need most.`,
    useThese: (n: number) => `Use these ${n}`,
    chosenOf: (n: number, max: number) => `${n} of ${max} chosen`,
    notChosen: (n: number) =>
      n === 1 ? '1 more transport was not chosen.' : `${n} more transports were not chosen.`,
    changeChoice: 'Change the transports',
  },
  where: {
    heading: 'Choose locations',
    lead: 'Choose at least one location. A second provider gives members a backup.',
    fitsNone: "No place can carry this node's transports yet. Fix one below, or add an account.",
    pickOne: 'Pick one or more places. Places at different providers give members a backup.',
    working: 'Working out what these places need.',
    makes: 'FCP makes',
    cost: 'Cost',
    cantUse: (n: number) => `Can't be used yet (${n})`,
    morePlaces: 'More locations',
    addLocation: 'Add a location',
    addZone: 'Add a zone',
    addAccount: 'Add a provider account',
    noAccount: {
      title: 'No provider account yet',
      body: 'Connect a provider account to see available locations and prices.',
      action: 'Add a provider account',
    },
    originHost: 'The node answers only to its own name. Addresses here send that name.',
    certificate: (reason: string) =>
      `${reason} for the account's own certificate. Choose another under Options.`,
  },
  review: {
    heading: 'Review the change',
    node: 'Node',
    transports: 'Transports',
    where: 'Where',
    cost: 'Cost',
    apps: 'Apps',
    keepDirect: 'Create addresses and stay direct',
    starting: 'Starting',
    halfSetUp: 'An earlier try left this node half set up. The run picks up where it stopped.',
    modesOff: (names: string, n: number) =>
      `${names} ${n === 1 ? 'is' : 'are'} off, so members cannot pick ${n === 1 ? 'it' : 'them'} yet. The node is fronted, but nobody gets it until ${n === 1 ? 'that mode is' : 'they are'} on.`,
    openModes: 'Open Connection modes',
    stillWorks:
      'You can still front the node. Once live, it shows this warning until these apps can connect.',
    builtByHand: (n: number) =>
      `Members reach this node today through ${n === 1 ? 'a front' : 'fronts'} FCP did not build. Once the node is live, members get the new addresses instead and you can delete ${n === 1 ? 'it' : 'them'} at the provider.`,
    appsOff: (names: string) =>
      `Fronted delivery is off for ${names} apps. The run asks you to turn it on before going live.`,
  },
  run: {
    heading: (name: string) => `Fronting ${name}`,
    headingDone: (name: string) => `${name} is fronted`,
    headingStopped: (name: string) => `Fronting ${name} stopped`,
    lead: 'You can close this while FCP works.',
    close: 'Run in background',
    closeDone: 'Close',
    cancel: 'Cancel fronting',
    cancelAgain: 'Cancel, drop the new addresses',
    openNode: 'Open the node',
    tryAgain: 'Try again',
  },
} as const;

/* --------------------------------------------------------------- the hints */

/** What one address at a place costs a month, short: "about €9.00 a month". */
export function costHint(cost: EdgeCostView | null | undefined): string {
  if (!cost) return 'Price not read yet';
  switch (cost.basis) {
    case 'free':
      return 'Free (credits)';
    case 'unset':
      return 'No price set';
    default:
      return cost.monthly !== null && cost.currency
        ? `about ${money(cost.monthly, cost.currency)} a month${cost.plusTraffic ? ' plus traffic' : ''}`
        : 'Price not read yet';
  }
}

/** How full a place is: its addresses against its cap ("3 of 4 in use"), and the meter's share. */
export function loadHint(
  live: number | null | undefined,
  max: number | null | undefined,
): { words: string; fraction: number | null } {
  if (live === null || live === undefined) return { words: 'Use not known', fraction: null };
  if (!max || max <= 0)
    return { words: `${plural(live, 'address', 'addresses')} in use`, fraction: null };
  return { words: `${live} of ${max} in use`, fraction: Math.min(1, live / max) };
}

/** One checked country's view of a place (from gradeWords). */
export interface CountryGrade {
  country: string;
  /** gradeWords' label: Works / Blocked / Some addresses blocked / Not checked yet. */
  label: string;
  tone: Tone;
  /** A mark of the operator's wins over the checks. */
  markState?: 'proven' | 'blocked' | null;
  age?: string | null;
}

export interface CountryDot {
  country: string;
  tone: UiTone;
  /** "Iran: works, checked 4 min ago" (hover and screen reader). */
  title: string;
}

const dotTone = (g: CountryGrade): UiTone =>
  g.markState === 'proven' ? 'ok' : g.markState === 'blocked' ? 'bad' : toneOfBadge(g.tone);

/** The countries hint: one dot per checked country, and a short verdict over them. */
export function countryHint(
  grades: readonly CountryGrade[],
  nameOf: (code: string) => string,
): { dots: CountryDot[]; words: string; tone: UiTone } {
  if (grades.length === 0) return { dots: [], words: 'No country checks yet', tone: 'muted' };
  const dots = grades.map((g) => ({
    country: g.country,
    tone: dotTone(g),
    title: [
      `${nameOf(g.country)}: ${g.markState ? (g.markState === 'proven' ? 'works, your mark' : 'blocked, your mark') : g.label.toLowerCase()}`,
      g.age,
    ]
      .filter(Boolean)
      .join(', '),
  }));
  const bad = dots.filter((d) => d.tone === 'bad');
  const warn = dots.filter((d) => d.tone === 'warn');
  const ok = dots.filter((d) => d.tone === 'ok');
  if (bad.length > 0)
    return {
      dots,
      words: `Blocked in ${bad.length === 1 ? nameOf(bad[0]!.country) : plural(bad.length, 'country', 'countries')}`,
      tone: 'bad',
    };
  if (warn.length > 0)
    return {
      dots,
      words: `Partly blocked in ${warn.length === 1 ? nameOf(warn[0]!.country) : plural(warn.length, 'country', 'countries')}`,
      tone: 'warn',
    };
  if (ok.length === 0) return { dots, words: 'Not checked yet', tone: 'muted' };
  return {
    dots,
    words:
      ok.length === dots.length
        ? 'Works everywhere checked'
        : `Works in ${ok.length} of ${dots.length}`,
    tone: 'ok',
  };
}

/* -------------------------------------------------------------- candidates */

/** How well a place suits the node, best first. */
export type Fit = 'best' | 'fits' | 'untrusted' | 'no';

export interface Candidate {
  locationId: string;
  accountId: string;
  accountName: string;
  provider: string;
  layer: 'l4' | 'l7';
  label: string;
  /** Where members are told it is (the location's member place), for its flag. */
  country: string | null;
  isDefault: boolean;
  fit: Fit;
  /** Why it cannot be used (SETUP_ACCOUNT_REASONS codes; the account's, then the location's). */
  reasons: string[];
  /** Its default certificate cannot be had here: offered, never picked for you. */
  certificateRefusal: string | null;
  cost: EdgeCostView | null;
  live: number | null;
  max: number | null;
  grades: CountryGrade[];
}

/** The plan's view of an account (SetupPlanAccount). */
export interface PlanAccountLike {
  id: string;
  name: string;
  provider: string;
  layer: 'l4' | 'l7';
  compatible: boolean;
  reasons: string[];
  locations: ReadonlyArray<{
    id: string;
    label: string;
    placeKey: string;
    isDefault: boolean;
    qualified: boolean;
    compatible: boolean;
    reasons: string[];
    certificateRefusal?: string | null;
  }>;
}

/** What the Providers list says about one location (EdgeLocationAdmin), for the hints. */
export interface LocationFacts {
  country: string | null;
  cost: EdgeCostView | null;
  live: number | null;
  max: number | null;
}

/** How bad a place's countries look, for the order: blocked counts most, then partly blocked. */
function countryScore(grades: readonly CountryGrade[]): number {
  let score = 0;
  for (const g of grades) {
    const t = dotTone(g);
    if (t === 'bad') score += 100;
    else if (t === 'warn') score += 10;
    else if (t !== 'ok') score += 1;
  }
  return score;
}

const FIT_ORDER: Record<Fit, number> = { best: 0, fits: 1, untrusted: 2, no: 3 };

/**
 * Every location of every account the plan judged, as one list: the ones that
 * fit first (trusted, then not trusted yet), and inside each the countries
 * that see it best, then the emptiest, then the cheapest. The first trusted
 * one that is blocked nowhere is "Fits best". Accounts with no location are
 * not candidates (they show under "Can't be used yet").
 */
export function candidateRows(
  accounts: readonly PlanAccountLike[],
  factsOf: (locationId: string) => LocationFacts | null,
  gradesOf: (account: PlanAccountLike, placeKey: string) => CountryGrade[],
): Candidate[] {
  const rows: Candidate[] = accounts.flatMap((a) =>
    a.locations.map((l): Candidate => {
      const facts = factsOf(l.id);
      const usable = a.compatible && l.compatible;
      return {
        locationId: l.id,
        accountId: a.id,
        accountName: a.name,
        provider: a.provider,
        layer: a.layer,
        label: l.label,
        country: facts?.country ?? null,
        isDefault: l.isDefault,
        fit: !usable ? 'no' : l.qualified ? 'fits' : 'untrusted',
        reasons: usable ? [] : [...a.reasons, ...l.reasons],
        certificateRefusal: l.certificateRefusal ?? null,
        cost: facts?.cost ?? null,
        live: facts?.live ?? null,
        max: facts?.max ?? null,
        grades: gradesOf(a, l.placeKey),
      };
    }),
  );
  const load = (c: Candidate) => loadHint(c.live, c.max).fraction ?? 0.5;
  const price = (c: Candidate) =>
    c.cost?.basis === 'free' ? 0 : (c.cost?.monthly ?? Number.POSITIVE_INFINITY);
  rows.sort(
    (x, y) =>
      FIT_ORDER[x.fit] - FIT_ORDER[y.fit] ||
      countryScore(x.grades) - countryScore(y.grades) ||
      loadLevel(load(x)) - loadLevel(load(y)) ||
      price(x) - price(y) ||
      x.label.localeCompare(y.label),
  );
  const best = rows.find((r) => r.fit === 'fits' && !r.certificateRefusal);
  if (best && countryScore(best.grades) < 100) best.fit = 'best';
  return rows;
}

/** The chip at a card's right. */
export function fitChip(c: Pick<Candidate, 'fit'>): {
  label: string;
  tone: 'accent' | 'muted' | 'warn';
} {
  switch (c.fit) {
    case 'best':
      return { label: 'Fits best', tone: 'accent' };
    case 'fits':
      return { label: 'Fits', tone: 'muted' };
    case 'untrusted':
      return { label: 'Not trusted yet', tone: 'warn' };
    default:
      return { label: "Can't use", tone: 'muted' };
  }
}

/** What kind of place: "Load balancer" or "CDN". */
export const placeKind = (layer: 'l4' | 'l7'): string => (layer === 'l7' ? 'CDN' : 'Load balancer');

/** The second line of an untrusted card: what trusting it takes. */
export const UNTRUSTED_LINE = 'Its first address is tested before members get it.';

/* ------------------------------------------------------------- summaries */

/** The Node step's summary: "hel-direct-1 · 2 transports", or with one transport its name. */
export function nodeSummary(name: string, transports: readonly string[]): string {
  if (transports.length === 0) return name;
  return transports.length === 1
    ? `${name} · ${transports[0]}`
    : `${name} · ${plural(transports.length, 'transport', 'transports')}`;
}

/** The Where step's summary: "LB account A · Frankfurt", or "3 places". */
export function whereSummary(picks: ReadonlyArray<{ accountName: string; label: string }>): string {
  if (picks.length === 0) return '';
  if (picks.length === 1) return `${picks[0]!.accountName} · ${picks[0]!.label}`;
  return plural(picks.length, 'place', 'places');
}

/** The Review step's summary: the monthly total, short ("about €18.00 a month"), or "ready". */
export function costSummary(
  total: {
    totals: ReadonlyArray<{ currency: string; monthly: number }>;
    plusTraffic: boolean;
  } | null,
): string {
  if (!total || total.totals.length === 0) return 'ready';
  return `about ${total.totals.map((t) => money(t.monthly, t.currency)).join(' + ')} a month`;
}
