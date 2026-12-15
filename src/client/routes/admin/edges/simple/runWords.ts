/**
 * The protect flow's small pure helpers (unit-tested).
 *
 * Exports:
 *   TestItem, runTestItems(run)      the test card's lines from a run's `testLinks`
 *   isRealityLink(link)              whether a test link is a REALITY one (its line says to try sing-box too)
 *   runTestLines(run)                every line of the card, the ones already ticked included
 *   TEST_PROFILE_NOTE                under every test link: a short test only, remove the profile after
 *   replaceWords(item)               the "Doesn't work" confirmation: the address it removes and replaces
 *   needButtons(code)                the one button (at most one secondary, and a quiet third) of an interruption
 *   automationOn(config)             the four switches `POST automation` sets, read back as one
 *   automationState(config), automationNote(state)   what those switches mean apart
 *   nodeAutomationWords(config, node)  the node page's automatic-replacement card
 *   spareInUseWords(config, node, slot?), heldSpareWords(slot)  whether a spare would go in use
 *   upkeepAddsMissing(config, node)  whether automatic upkeep adds what a node still lacks
 *   providerPickWords(view, opts)    the node's provider set card in words (notes as headline + facts)
 *   planWords(plan)                  the review sentence pieces of a plan
 *   hideButton(n), moreDirectWords(n)  the "hide the unsupported direct addresses" words
 */
import type {
  ProviderSetView,
  SetupRunAdmin,
  SetupPlanResponse,
} from '../../../../../shared/contracts/edges';
import { transportName } from '../lib/format';
import type { StatusFact, StatusWords } from './statusWords';
import type { RealityClientRefusal } from '../../../../../shared/contracts/realityClients';

export interface TestItem {
  edgeId: string;
  listenerKey: string;
  /** The transport in words (never the key); null when not known. */
  name: string | null;
  /** Empty for a named-connection retest of an address already in use. */
  link: string;
  method: 'test_link' | 'named_connection';
  endpoint: string;
  listenerRevision: number;
  configHash: string;
  /**
   * A REALITY line: what its transport refuses when the card was built (null =
   * sing-box and Mihomo get in too, or the panel could not say). Absent: not REALITY.
   */
  reality?: { refusal: RealityClientRefusal | null };
}

/** A run listener's transport in words, by key (null when the run predates it). */
export function runListenerName(
  run: Pick<SetupRunAdmin, 'listeners'>,
  listenerKey: string,
): string | null {
  const t = run.listeners.find((l) => l.listenerKey === listenerKey)?.transport;
  return t ? transportName(t) : null;
}

/**
 * One test line's name: the transport in words, and where the address is when
 * the run protects the node from more than one location ("REALITY in Region B").
 */
export function runLineName(
  run: Pick<SetupRunAdmin, 'listeners'> & Partial<Pick<SetupRunAdmin, 'picks'>>,
  edgeId: string,
  listenerKey: string,
): string | null {
  const base = runListenerName(run, listenerKey);
  const picks = run.picks ?? [];
  if (picks.length <= 1) return base;
  const where = run.listeners.find((l) => l.edgeId === edgeId)?.locationId ?? null;
  const label = picks.find((p) => p.locationId === where)?.label;
  return label ? `${base ?? 'Address'} in ${label}` : base;
}

/** "Not checked from outside over IPv6": a family no outside source could test. */
export function notCheckedWords(families: ReadonlyArray<4 | 6>): string {
  if (families.includes(4) && families.includes(6)) return 'Not checked from outside';
  return `Not checked from outside over IPv${families.includes(6) ? 6 : 4}`;
}

/**
 * The addresses the outside check passed with a family nothing could test
 * (FCP's own server has no IPv6, a source takes no IPv6 literal): one line
 * each, so the gap stays visible without stopping the run.
 */
export function runNotCheckedLines(
  run: Pick<SetupRunAdmin, 'listeners'> & Partial<Pick<SetupRunAdmin, 'picks'>>,
): Array<{ key: string; text: string }> {
  return run.listeners
    .filter((l): l is typeof l & { edgeId: string } => l.edgeId !== null && l.notChecked.length > 0)
    .map((l) => {
      const words = notCheckedWords(l.notChecked);
      return {
        key: `${l.listenerKey}:${l.edgeId}`,
        text: `${runLineName(run, l.edgeId, l.listenerKey) ?? 'New address'}: ${words[0]!.toLowerCase()}${words.slice(1)}.`,
      };
    });
}

export function runTestItems(
  run: Pick<SetupRunAdmin, 'testLinks'> & Partial<Pick<SetupRunAdmin, 'listeners' | 'picks'>>,
): TestItem[] {
  return run.testLinks.map((l) => ({
    edgeId: l.edgeId,
    listenerKey: l.listenerKey,
    name: run.listeners
      ? runLineName({ listeners: run.listeners, picks: run.picks }, l.edgeId, l.listenerKey)
      : null,
    link: l.link,
    method: l.method,
    endpoint: l.binding.endpoint,
    listenerRevision: l.binding.listenerRevision,
    configHash: l.binding.configHash,
    ...(isRealityLine(run, l) ? { reality: { refusal: l.realityClients ?? null } } : {}),
  }));
}

/** Whether a share link is a REALITY one (`security=reality`). */
export function isRealityLink(link: string): boolean {
  return /^vless:\/\/[^?#]*\?[^#]*\bsecurity=reality(?:&|#|$)/.test(link);
}

/** Whether a test line is a REALITY transport's: its verdict came back, or its listener says so. */
function isRealityLine(
  run: Partial<Pick<SetupRunAdmin, 'listeners'>>,
  l: SetupRunAdmin['testLinks'][number],
): boolean {
  if (l.realityClients !== undefined || isRealityLink(l.link)) return true;
  return (
    run.listeners?.find((x) => x.listenerKey === l.listenerKey)?.transport?.security === 'reality'
  );
}

/**
 * The whole test card of a run: the lines still to test (`testLinks`) and the
 * ones already ticked (`testedEndpoints`), in the run's listener order. Each
 * tick is saved on its own, so between a tick and the rebuilt card the ticked
 * line is still among the links: a line counts as done when its tick is newer
 * than its link. A link issued after the tick (a retest) is pending again.
 */
export function runTestLines(
  run: Pick<SetupRunAdmin, 'testLinks' | 'testedEndpoints' | 'listeners'> &
    Partial<Pick<SetupRunAdmin, 'picks'>>,
): { items: TestItem[]; done: Set<string> } {
  const current = run.listeners.filter((l) => l.layer === 'l4' && l.edgeId !== null);
  const linkOf = new Map(run.testLinks.map((l) => [l.edgeId, l]));
  const tickOf = new Map(run.testedEndpoints.map((t) => [t.edgeId, t]));
  const items: TestItem[] = [];
  const done = new Set<string>();
  for (const l of current) {
    const edgeId = l.edgeId!;
    const link = linkOf.get(edgeId);
    const tick = tickOf.get(edgeId);
    const ticked =
      tick !== undefined && (!link || Date.parse(tick.at) >= Date.parse(link.binding.issuedAt));
    if (link)
      items.push(
        runTestItems({ testLinks: [link], listeners: run.listeners, picks: run.picks })[0]!,
      );
    else if (ticked)
      items.push({
        edgeId,
        listenerKey: tick.listenerKey,
        name: runLineName(run, edgeId, tick.listenerKey),
        link: '',
        method: 'test_link',
        endpoint: tick.endpoint,
        listenerRevision: 0,
        configHash: '',
      });
    if (ticked) done.add(edgeId);
  }
  return { items, done };
}

/**
 * Under every test link: the profile is for one short test. Left connected in
 * a client, it keeps using the test account until the backend limits it.
 */
export const TEST_PROFILE_NOTE =
  'For a short test only. Remove the profile from the client afterwards, or it uses up the test account.';

/**
 * The "Doesn't work" confirmation of one test line: it names the address (and
 * its transport when known) and says it is removed and replaced, for good.
 */
export function replaceWords(item: Pick<TestItem, 'name' | 'endpoint'>): {
  title: string;
  body: string;
} {
  const what = item.name ? `${item.name} at ${item.endpoint}` : item.endpoint;
  return {
    title: `Replace ${item.endpoint}?`,
    body: `${what} is removed at the provider and a new address made in its place to test. This cannot be undone. If no new address can be made now, nothing is removed.`,
  };
}

export type NeedAction =
  | 'retry'
  | 'retry_another_address'
  | 'check_again'
  | 'accept_partial'
  | 'choose_account'
  | 'test_account'
  | 'thaw'
  | 'manual_setup'
  | 'choose_mode'
  | 'continue'
  | 'review'
  | 'family'
  | 'quarantine'
  | 'approve';

export interface NeedButton {
  label: string;
  action: NeedAction;
}
export interface NeedButtons {
  primary: NeedButton;
  secondary?: NeedButton;
  /** A quiet third choice (a link under the buttons): only where the card has three ways on. */
  more?: NeedButton;
  /** A sentence instead of a second button. */
  hint?: string;
}

const B = (label: string, action: NeedAction): NeedButton => ({ label, action });

/**
 * One card, one sentence, one button, at most one secondary (plan 1.3). The
 * two cards the outside check stops on also offer the check again, quietly.
 */
export function needButtons(code: string): NeedButtons {
  switch (code) {
    case 'account_untested':
      return {
        primary: B('Test again', 'test_account'),
        secondary: B('Choose another account', 'choose_account'),
      };
    case 'account_incompatible':
      return { primary: B('Choose another account', 'choose_account') };
    case 'maintenance':
      return { primary: B('Resume new work', 'thaw') };
    case 'too_many_inbounds':
    case 'use_manual_setup':
      return { primary: B('Open its node page', 'manual_setup') };
    case 'choose_mode':
      return { primary: B('Choose connection mode', 'choose_mode') };
    case 'internal_error':
      return { primary: B('Try again', 'retry') };
    case 'provider_failed':
      return {
        primary: B('Try again', 'retry'),
        secondary: B('Choose another account', 'choose_account'),
      };
    case 'address_unreachable':
      // A new load balancer can take a while to answer: the same address,
      // checked afresh, before a new one is bought.
      return {
        primary: B('Check again', 'check_again'),
        secondary: B('Try another address', 'retry_another_address'),
        more: B('Go live anyway', 'accept_partial'),
      };
    case 'blocked_in':
      // Its first check found the address blocked in a censored country while
      // it works from elsewhere: a new one is likely in another range.
      return {
        primary: B('Try another address', 'retry_another_address'),
        secondary: B('Use it anyway', 'accept_partial'),
        more: B('Check again', 'check_again'),
        hint: 'A new address may land in a range that country does not block.',
      };
    case 'try_it':
      // Per line on the test card: each tick is saved on its own, "Doesn't work"
      // replaces that one address; the run carries on once every line works.
      return {
        primary: B('Works', 'continue'),
        secondary: B('Doesn’t work', 'retry_another_address'),
        hint: 'Each tick saves at once. The run continues by itself when every address works.',
      };
    case 'review_changed':
      return { primary: B('Review the change', 'review') };
    case 'hide_failed':
      return {
        primary: B('Check again', 'retry'),
        hint: 'Or hide them in the backend yourself, then check again.',
      };
    case 'family_disabled':
      return { primary: B('Turn on for those apps', 'family') };
    case 'quarantined':
      return { primary: B('Review', 'quarantine') };
    case 'node_not_approved':
      // The approval card below carries this button. No retry: the run would only
      // park here again, and it carries on by itself once the node is approved.
      return {
        primary: B('Approve go-live', 'approve'),
        hint: 'The run continues by itself once you approve.',
      };
    case 'coverage_incomplete':
    case 'rehearsal_failed':
    default:
      return { primary: B('Try again', 'retry') };
  }
}

type AutomationConfig = {
  enabled: boolean;
  autoRotate: boolean;
  autoProvisionToDesired: boolean;
  probe: { enabled: boolean };
  /** FCP's own client check replaces a blocked address without a spare (absent: off). */
  clientCheck?: { enabled: boolean };
};

/** A missing address as the providers view names it (`ProviderSetView['missing']`). */
type MissingPlace = { locationId: string | null; label: string | null; accountName: string | null };

/**
 * Where a spare stands against the pool (the providers view, and the dry run
 * for a new one): whether putting it in use would get it a slot now (null: not
 * known), and what the held slots wait for.
 */
export interface SpareSlot {
  takesSlot: boolean | null;
  missing: ReadonlyArray<MissingPlace>;
  /** Free slots held for `missing` (the view's `pool.held`). */
  held?: number;
}

/** "A (Acct)", "A (Acct) or B (Acct)": the distinct named locations of what is missing. */
function missingPlaces(missing: ReadonlyArray<MissingPlace>): string[] {
  const out: string[] = [];
  for (const m of missing) {
    if (!m.label) continue;
    const name = m.accountName ? `${m.label} (${m.accountName})` : m.label;
    if (!out.includes(name)) out.push(name);
  }
  return out;
}

const orList = (xs: string[]): string =>
  xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} or ${xs[xs.length - 1]}`;

/**
 * Why a tested spare would stay a spare: the free slot is held for what the
 * node still lacks (reserved allocation), and the two ways on: Replace address
 * (swap one in use for it), or remove the location that lacks an address.
 */
export function heldSpareWords(slot: Pick<SpareSlot, 'missing' | 'held'>): string {
  const places = missingPlaces(slot.missing);
  const slots = (slot.held ?? 1) > 1 ? 'free slots are' : 'free slot is';
  if (places.length === 0)
    return `It stays a spare. The ${slots} held for an address this node still lacks. To use it, choose Replace under Address actions on a published address.`;
  return `It stays a spare. The ${slots} held for an address in ${orList(places)}, which this node still lacks. To use it, choose Replace under Address actions on a published address, or remove ${places.length === 1 ? 'that location' : 'those locations'} from the node under Addresses, Address settings.`;
}

/**
 * Whether a spare stays a spare: with automatic publishing on, a node that
 * wants more addresses in use than it has gets a tested spare put in use by
 * the next upkeep pass (every 5 minutes), so "keep" or "add" a spare can mean
 * one more address in use. The sentence says so, or null when it stays a spare.
 * A spare that would get no slot (`slot.takesSlot` false: the free slots are
 * held for what the node still lacks) stays a spare whatever the switches, and
 * the sentence says why (`heldSpareWords`).
 */
export function spareInUseWords(
  config: { enabled: boolean; autoPublishStandby: boolean },
  node: {
    enabled: boolean;
    setupOwned: boolean;
    wantedPublished: number;
    publishedEdgeIds: ReadonlyArray<string | null>;
  },
  slot: SpareSlot | null = null,
): string | null {
  if (!node.enabled || node.setupOwned) return null;
  const published = node.publishedEdgeIds.filter(Boolean).length;
  const wanted = node.wantedPublished;
  if (wanted <= published) return null;
  if (slot?.takesSlot === false) return heldSpareWords(slot);
  if (!config.enabled || !config.autoPublishStandby) return null;
  return `It may go in use right away. This node wants ${wanted} ${wanted === 1 ? 'address' : 'addresses'} in use and has ${published}.`;
}

/**
 * Whether automatic upkeep provisions what a node still lacks: the master
 * switch and `edge.autoProvisionToDesired` (convex/edgeReconcile.ts step 5),
 * on a node that is switched on and that no guided setup owns.
 */
export function upkeepAddsMissing(
  config: { enabled: boolean; autoProvisionToDesired: boolean },
  node: { enabled: boolean; setupOwned: boolean },
): boolean {
  return config.enabled && config.autoProvisionToDesired && node.enabled && !node.setupOwned;
}

/** The four switches `POST automation {on}` sets, read back as one. */
export function automationOn(config: AutomationConfig): boolean {
  return (
    config.enabled && config.autoRotate && config.autoProvisionToDesired && config.probe.enabled
  );
}

/**
 * What the switches mean apart (a test deployment keeps spares by hand,
 * docs/beta-deploy.md "Walking automatic rotation"):
 *   replaces     a blocked address can be replaced on its own: the master switch
 *                and automatic rotation (each node also opts in)
 *   makesSpares  upkeep makes new spares and fills pools (billable)
 *   probes       reachability probes run
 *   checksItself FCP makes the replacement and checks it with its own clients
 *                (no tested spare needed)
 */
export interface AutomationState {
  replaces: boolean;
  makesSpares: boolean;
  probes: boolean;
  checksItself: boolean;
}
export function automationState(config: AutomationConfig): AutomationState {
  return {
    replaces: config.enabled && config.autoRotate,
    makesSpares: config.enabled && config.autoProvisionToDesired,
    probes: config.probe.enabled,
    checksItself: config.enabled && config.clientCheck?.enabled === true,
  };
}

/** The Edges home's line under the switch when replacement is on but not all of it. */
export function automationNote(state: AutomationState): string | null {
  if (!state.replaces) return null;
  // Replacements are made and checked by FCP: spares are optional.
  if (state.checksItself)
    return state.probes
      ? null
      : 'Reachability checks are off. Only member reports can flag a block.';
  if (!state.makesSpares && !state.probes)
    return 'FCP makes no spares on its own, and reachability checks are off.';
  if (!state.makesSpares)
    return 'FCP makes no spares on its own. Each replacement uses a spare you added and tested.';
  if (!state.probes) return 'Reachability checks are off. Only member reports can flag a block.';
  return null;
}

/**
 * The node page's "Replace addresses automatically on this node" card: what
 * actually decides whether this node's blocked address is replaced (the master
 * switch, automatic rotation, a setup run that owns the node, this node's own
 * switch), and on its own line whether spares come back by themselves.
 * `runLive: false` = no setup run is working on a setup-owned node (a cancelled
 * or failed one left it): it is simply not live yet.
 */
export function nodeAutomationWords(
  config: AutomationConfig,
  node: { autoRotate: boolean; setupOwned: boolean; runLive?: boolean },
): { line: string; spares: string | null } {
  const spares = config.autoProvisionToDesired
    ? null
    : 'FCP makes no spares on its own (Settings, Automatic work). After each replacement, the next spare has to be added.';
  if (!config.enabled)
    return {
      line: 'Address automation is off for every node: turn on automatic replacement on Servers, Overview.',
      spares: null,
    };
  if (!config.autoRotate)
    return {
      line: 'Automatic replacement is off for every node (Settings, Automatic work), so this switch does nothing yet.',
      spares: null,
    };
  if (node.setupOwned && node.runLive === false)
    return {
      line: 'Automatic replacement starts once this node goes live.',
      spares: null,
    };
  if (node.setupOwned)
    return {
      line: 'Automatic replacement starts once the setup run on this node is done.',
      spares: null,
    };
  if (!node.autoRotate)
    return {
      line: 'Off for this node: a blocked address shows under Action needed for you to replace.',
      spares: null,
    };
  if (config.clientCheck?.enabled)
    return {
      line: "When an address looks blocked, FCP makes a new one in one of this node's locations, checks it with its own clients and moves members to it.",
      spares: null,
    };
  return {
    line: 'When an address looks blocked, FCP switches members to a tested spare on its own.',
    spares,
  };
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const direct = (n: number) => plural(n, 'direct address', 'direct addresses');

/** The button that consents to hiding `n` unsupported direct addresses (Hosts). */
export const hideButton = (n: number): string => `Front and hide ${direct(n)}`;

/** "N more direct addresses ... cannot carry:", for Hosts found after the review. */
export function moreDirectWords(n: number): string {
  return `${n === 1 ? 'One more direct address' : `${n} more direct addresses`} on the backend ${n === 1 ? 'uses' : 'use'} a transport the new address cannot carry:`;
}

export interface PlanWords {
  /** The one review sentence. */
  sentence: string;
  /** The uncovered direct Hosts, or null when nothing needs consent. */
  uncovered: { count: number; remarks: string[]; uuids: string[]; statement: string } | null;
  /** The fleet-wide rendering consequence, or null. */
  renderGlobal: string | null;
  /** The primary button label. */
  button: string;
  /** Which subscription formats the protected transports cover. */
  formats: string;
}

export function planWords(
  plan: Pick<
    SetupPlanResponse,
    'nodeName' | 'inbounds' | 'requiredListeners' | 'directHosts' | 'renderGlobal'
  >,
  accountName: string,
  /** How many addresses the run creates (a set may need more than one per transport). */
  addresses: number = plan.requiredListeners.length,
): PlanWords {
  const required = addresses;
  const sentence = `FCP creates ${plural(required, 'address', 'addresses')} in ${accountName}, checks ${required === 1 ? 'it' : 'each one'} from outside and with the app check, then moves ${plan.nodeName} behind ${required === 1 ? 'it' : 'them'}.`;
  const unc = plan.directHosts.filter((h) => !h.covered);
  const uncovered =
    unc.length === 0
      ? null
      : {
          count: unc.length,
          remarks: unc.map((h) => h.remark),
          uuids: unc.map((h) => h.uuid),
          statement: `${direct(unc.length)} on the backend ${unc.length === 1 ? 'uses' : 'use'} a transport the new address cannot carry. Fronting hides ${unc.length === 1 ? 'it' : 'them'}, and members on ${unc.length === 1 ? 'it' : 'them'} must switch to a supported transport.`,
        };
  const others = plan.renderGlobal.affectedRelays;
  const renderGlobal = !plan.renderGlobal.willEnable
    ? null
    : others.length === 0
      ? 'Going live also turns on fronted delivery.'
      : `Going live also turns on fronted delivery for ${plural(others.length, 'other node', 'other nodes')} that ${others.length === 1 ? 'is' : 'are'} ready for it (${others.join(', ')}).`;
  const button = uncovered ? hideButton(uncovered.count) : 'Front this node';
  // The protected transports only: on a node with more than one run takes, the
  // plan lists every frontable one but the run carries the chosen ones.
  const protectedOnes = plan.inbounds.filter(
    (i) => i.frontable && plan.requiredListeners.includes(i.listenerKey),
  );
  const all = (k: 'links' | 'singbox' | 'clash') =>
    protectedOnes.length > 0 && protectedOnes.every((i) => i.formats[k]);
  const names = [
    all('links') ? 'link' : null,
    all('singbox') ? 'sing-box' : null,
    all('clash') ? 'Clash' : null,
  ].filter((n): n is string => n !== null);
  const formats =
    names.length === 3
      ? 'Works for every subscription format.'
      : names.length === 0
        ? 'No subscription format is fully covered yet.'
        : `Works for ${names.join(' and ')} subscriptions. Other formats keep the direct address.`;
  return { sentence, uncovered, renderGlobal, button, formats };
}

/** What a chosen set of picks makes, in words (the protect sheet's summary). */
export interface SetWords {
  /** One line per pick: how many addresses it gets. */
  lines: Array<{ locationId: string; text: string }>;
  /** Transports no picked location carries, or null. */
  uncovered: string | null;
  /** Transports with no backup at another provider, or null. */
  reduced: string | null;
  /** Too many addresses for one node, or null. */
  tooLarge: string | null;
  /** Where the addresses go, for the review sentence. */
  where: string;
}

export function setWords(
  set: {
    picks: Array<{ locationId: string; accountId: string; label: string }>;
    targets: Array<{ listenerKey: string; locationId: string }>;
    reduced: Array<{ listenerKey: string }>;
    uncovered: string[];
    tooLarge: boolean;
  },
  nameOf: (listenerKey: string) => string,
  accountNameOf: (accountId: string) => string,
): SetWords {
  const lines = set.picks.map((p) => {
    const n = set.targets.filter((t) => t.locationId === p.locationId).length;
    return {
      locationId: p.locationId,
      text: `${plural(n, 'address', 'addresses')} in ${p.label} (${accountNameOf(p.accountId)}).`,
    };
  });
  const names = (keys: string[]) => [...new Set(keys)].map(nameOf).join(', ');
  const uncovered =
    set.uncovered.length > 0
      ? `No picked location carries ${names(set.uncovered)}. Add one that can.`
      : null;
  const reduced =
    set.reduced.length > 0
      ? `Members on ${names(set.reduced.map((r) => r.listenerKey))} have no backup at another provider.`
      : null;
  const tooLarge = set.tooLarge
    ? 'These locations need more addresses than one node can use.'
    : null;
  const where =
    set.picks.length === 1
      ? `${accountNameOf(set.picks[0]!.accountId)} (${set.picks[0]!.label})`
      : `${set.picks.length} locations`;
  return { lines, uncovered, reduced, tooLarge, where };
}

/** What every step of Front a node calls an account: the one name source. */
export type AccountNameOf = (accountId: string | null, carried?: string | null) => string;

/**
 * One name per account on every step (Where, Review, the rail, Run): the
 * account's display name from the plan's account list, else the name the run
 * carries for it, else neutral words. Never a raw id, so the steps cannot
 * disagree about which account a place belongs to.
 */
export function accountNames(accounts: ReadonlyArray<{ id: string; name: string }>): AccountNameOf {
  const byId = new Map(accounts.map((a) => [a.id, a.name.trim()]));
  return (accountId, carried) =>
    (accountId ? byId.get(accountId) : undefined) || carried?.trim() || 'An account';
}

/** Per pick of a run: how many of its addresses are made and published, in words. */
export function runPickLines(
  run: Pick<SetupRunAdmin, 'listeners' | 'picks'> & {
    plan?: { accounts: ReadonlyArray<{ id: string; name: string }> } | null;
  },
  accountNameOf: AccountNameOf = accountNames(run.plan?.accounts ?? []),
): Array<{ locationId: string; text: string }> {
  if (run.picks.length <= 1) return [];
  return run.picks
    .filter((p): p is typeof p & { locationId: string } => p.locationId !== null)
    .map((p) => {
      const mine = run.listeners.filter((l) => l.locationId === p.locationId);
      const published = mine.filter((l) => l.published).length;
      const where = `${p.label ?? 'A location'} (${accountNameOf(p.accountId, p.accountName)})`;
      return {
        locationId: p.locationId,
        text:
          published === mine.length && mine.length > 0
            ? `${where}: ${plural(mine.length, 'address', 'addresses')}, in use.`
            : `${where}: ${plural(mine.length, 'address', 'addresses')}, ${published} in use.`,
      };
    });
}

/**
 * A monthly cap counted in addresses: how many it fits and how many are
 * wanted (the ones that stay plus the missing ones). A replacement is made
 * before the blocked address goes, so it needs room for one more. Empty when
 * the numbers are not known.
 */
export function capRoomWords(room: { capFits?: number; capWanted?: number }): string {
  const { capFits: fits, capWanted: wanted } = room;
  if (typeof fits !== 'number' || typeof wanted !== 'number') return '';
  return `The cap fits ${plural(fits, 'address', 'addresses')} and ${wanted} ${wanted === 1 ? 'is' : 'are'} wanted, and a replacement needs room for one more.`;
}

/**
 * A node's provider set in words (the node page's card): per location, then the
 * locations that hold one of its addresses outside the set (`outside`: the set
 * changes only when a run goes live, so the spare of a re-protect that failed
 * sits there), then what members miss. What is still missing names its
 * locations, and says who adds it: automatic upkeep only when `upkeepAdds`
 * (`upkeepAddsMissing`) and the location is trusted (else a spare made there
 * by hand and tested), else nothing on its own, with the two ways on. When
 * upkeep is on but holds back (`upkeepHold`), the note says what holds it: the
 * account's monthly cap with how many addresses it fits and how many are
 * wanted, or a location outside what the node was approved for.
 */
export function providerPickWords(
  view: Pick<
    ProviderSetView,
    'picks' | 'reduced' | 'coolingOnly' | 'uncarried' | 'deficit' | 'hasSet'
  > &
    Partial<Pick<ProviderSetView, 'outside' | 'missing' | 'upkeepHold'>>,
  opts: { nameOf?: (listenerKey: string) => string; now?: number; upkeepAdds?: boolean } = {},
): {
  picks: Array<{
    locationId: string;
    counts: string;
    cooling: string | null;
    /** The provider refused to create an address here: headline, then what to do and what happens meanwhile. */
    refused: StatusWords | null;
  }>;
  outside: Array<{ locationId: string; counts: string; why: string }>;
  /** What members miss and what is still missing, each a headline with its facts. */
  notes: StatusWords[];
} {
  const nameOf = opts.nameOf ?? ((k: string) => k);
  const now = opts.now ?? Date.now();
  const picks = view.picks.map((p) => {
    const left = p.coolingUntil
      ? Math.max(1, Math.ceil((Date.parse(p.coolingUntil) - now) / 60_000))
      : 0;
    const refusedLeft = p.refusedUntil
      ? Math.max(1, Math.ceil((Date.parse(p.refusedUntil) - now) / 3_600_000))
      : 0;
    return {
      locationId: p.locationId,
      counts: `${p.inUse} in use, ${p.spare} spare.`,
      cooling:
        left > 0
          ? `An address here was just blocked. Automatic work skips this location for about ${plural(left, 'minute', 'minutes')}.`
          : null,
      refused:
        refusedLeft > 0
          ? {
              headline: 'The provider refused to create an address here',
              facts: [
                { label: 'To fix', text: 'Check its quota and settings at the provider.' },
                {
                  label: 'Meanwhile',
                  text: `Automatic work uses other locations for about ${plural(refusedLeft, 'hour', 'hours')}, or until you add an address here by hand.`,
                },
              ],
            }
          : null,
    };
  });
  const outside = (view.outside ?? []).map((o) => ({
    locationId: o.locationId,
    counts: `${o.inUse} in use, ${o.spare} spare.`,
    why:
      o.inUse > 0
        ? "Not one of this node's locations, but members get its address here. Locations change only when a run goes live."
        : "Not one of this node's locations. A run that never went live, or a hand-added spare, left it here. Add this location to keep it, or delete the spare.",
  }));
  const names = (keys: string[]) => [...new Set(keys)].map(nameOf).join(', ');
  const notes: StatusWords[] = [];
  const short = (headline: string): StatusWords => ({ headline, facts: [] });
  if (view.uncarried.length > 0)
    notes.push(short(`No location here carries ${names(view.uncarried)}. Add one that can.`));
  if (view.coolingOnly.length > 0)
    notes.push(short(`Every location for ${names(view.coolingOnly)} is cooling after a block.`));
  if (view.reduced.length > 0)
    notes.push(
      short(
        `Members on ${names(view.reduced.map((r) => r.listenerKey))} have no backup at another provider.`,
      ),
    );
  if (view.hasSet && view.deficit > 0) {
    const places = [...new Set((view.missing ?? []).map((m) => m.label).filter((l) => !!l))];
    // Where no address was tested yet, upkeep buys nothing (it would buy in
    // another location, an address that could only be a spare).
    const untrusted = [
      ...new Set(
        (view.missing ?? [])
          .filter((m) => m.trusted === false)
          .map((m) => m.label)
          .filter((l) => !!l),
      ),
    ];
    const what = `${plural(view.deficit, 'address is', 'addresses are')} still missing${places.length > 0 ? ` (${places.join(', ')})` : ''}`;
    const it = view.deficit === 1 ? 'it' : 'them';
    const hold = opts.upkeepAdds ? (view.upkeepHold ?? null) : null;
    const facts = (why: string, fix: string, ...more: StatusFact[]): StatusWords => ({
      headline: what,
      facts: [{ label: 'Why', text: why }, ...more, { label: 'To fix', text: fix }],
    });
    const room = hold?.code === 'account_spend_cap_reached' ? capRoomWords(hold) : '';
    notes.push(
      opts.upkeepAdds && untrusted.length > 0
        ? facts(
            'Automatic upkeep adds none in a location until an address there is tested.',
            `Add a spare in ${untrusted.join(', ')} and test it.`,
          )
        : hold?.code === 'account_spend_cap_reached'
          ? facts(
              `The account's monthly spend cap holds ${it} back.`,
              'Raise the cap on the account, or remove an address.',
              ...(room ? [{ label: 'Cap', text: room }] : []),
            )
          : hold?.code === 'outside_approved_shape'
            ? facts(
                `The node was not approved for an address there, so automatic upkeep cannot add ${it}.`,
                'Review and approve the node again.',
              )
            : opts.upkeepAdds
              ? short(`${what}; automatic upkeep adds ${it}.`)
              : places.length > 0
                ? facts(
                    `Nothing adds ${it} on its own.`,
                    `Add a spare there, or remove ${places.length === 1 ? 'the location' : 'those locations'} under Addresses, Address settings.`,
                  )
                : facts(`Nothing adds ${it} on its own.`, 'Add a spare address.'),
    );
  }
  return { picks, outside, notes };
}

/** A cell's tone (the servers/ui `UiTone`, kept here so convex code importing this file stays free of client aliases). */
type UiTone = 'ok' | 'warn' | 'bad' | 'info' | 'muted';
const TONE_RANK: Record<UiTone, number> = { bad: 4, warn: 3, info: 2, ok: 1, muted: 0 };
/** The worst of several tones (as servers/ui `worstTone`). */
const worstTone = (tones: readonly UiTone[]): UiTone =>
  tones.reduce<UiTone>((w, t) => (TONE_RANK[t] > TONE_RANK[w] ? t : w), 'muted');

/** One cell of the Run step's country table: a dot and a short word. */
export interface RunCountryCell {
  tone: UiTone;
  word: string;
  /** The country and why, for a tooltip (one line per address when a transport has several). */
  title: string;
}

/** The Run step's country table: one row per transport, one column per checked country. */
export interface RunCountryTable {
  countries: string[];
  rows: Array<{
    listenerKey: string;
    name: string;
    /** Where its addresses are ("Frankfurt", "2 places"), or null on a one-place run. */
    where: string | null;
    cells: Record<string, RunCountryCell>;
  }>;
}

/**
 * The new addresses' first checks from each country, folded to one row per
 * transport (a transport with addresses in several places shows its worst
 * answer, with each place in the tooltip). Countries keep the order they are
 * checked in. Empty when no address is up yet.
 */
export function runCountryTable(
  run: Pick<SetupRunAdmin, 'listeners'> & Partial<Pick<SetupRunAdmin, 'picks'>>,
  chipsOf: (edgeId: string) => ReadonlyArray<{
    country: string;
    label: string;
    tone: UiTone;
    title: string;
  }>,
): RunCountryTable {
  const picks = run.picks ?? [];
  const placeOf = (locationId: string | null) =>
    picks.find((p) => p.locationId === locationId)?.label ?? null;
  const countries: string[] = [];
  const byKey = new Map<
    string,
    {
      places: Set<string>;
      perCountry: Map<
        string,
        Array<{ tone: UiTone; word: string; title: string; place: string | null }>
      >;
    }
  >();
  for (const l of run.listeners) {
    if (l.edgeId === null) continue;
    const place = placeOf(l.locationId);
    const entry = byKey.get(l.listenerKey) ?? { places: new Set<string>(), perCountry: new Map() };
    byKey.set(l.listenerKey, entry);
    if (place) entry.places.add(place);
    for (const c of chipsOf(l.edgeId)) {
      if (!countries.includes(c.country)) countries.push(c.country);
      const list = entry.perCountry.get(c.country) ?? [];
      list.push({ tone: c.tone, word: c.label, title: c.title, place });
      entry.perCountry.set(c.country, list);
    }
  }
  const rows = [...byKey.entries()]
    .filter(([, e]) => e.perCountry.size > 0)
    .map(([listenerKey, e]) => {
      const cells: Record<string, RunCountryCell> = {};
      for (const [country, list] of e.perCountry) {
        const tone = worstTone(list.map((x) => x.tone));
        const pick = list.find((x) => x.tone === tone) ?? list[0]!;
        cells[country] = {
          tone,
          word: pick.word,
          title: list
            .map((x) => `${x.place ? `${x.place}: ` : ''}${x.word}${x.title ? `. ${x.title}` : ''}`)
            .join('\n'),
        };
      }
      const where =
        picks.length <= 1 || e.places.size === 0
          ? null
          : e.places.size === 1
            ? [...e.places][0]!
            : plural(e.places.size, 'place', 'places');
      return {
        listenerKey,
        name: runListenerName(run, listenerKey) ?? 'Transport',
        where,
        cells,
      };
    });
  return { countries: rows.length > 0 ? countries : [], rows };
}
