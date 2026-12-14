/**
 * Set up FCP (`/admin/setup`, ./SetupPage.svelte), the pure part: its steps,
 * where a closed tab resumes, the "How members connect" cards, the SNI list
 * form, the set-up run's lines and the Done words. Unit-tested in
 * setupModel.test.ts; the words are scanned by src/client/lib/adminCopy.test.ts.
 *
 *   1 connect   Connect your backend (Add a backend's fields and requests)
 *   2 members   How members connect: the seeded modes as cards; a REALITY card
 *               asks for a cover site and SNIs (an SNI list, checked at once)
 *   3 setup     Set it up: the backend set-up run, in plain words
 *   4 node      Add your first node (Add a node, inside this rail)
 *   5 reach     Reach censored countries (optional): a provider account, then Front a node
 *   done        the default mode becomes the first one a node serves
 *
 * There is no default cover site or SNI anywhere: the operator types them.
 */
import {
  DEFAULT_MODE_SETUP,
  type BackendSetupView,
  type ModeSetupInput,
  type ServerSummary,
} from '../../../../../shared/contracts/servers';
import type { StepDialogStep } from '../ui/parts';

export type SetupStep = 'connect' | 'members' | 'setup' | 'node' | 'reach' | 'done';
/** The rail's five steps (Done follows them). */
export const SETUP_RAIL: readonly Exclude<SetupStep, 'done'>[] = [
  'connect',
  'members',
  'setup',
  'node',
  'reach',
];
export const SETUP_STEPS: readonly SetupStep[] = [...SETUP_RAIL, 'done'];

export const STEP_TITLES: Record<SetupStep, string> = {
  connect: 'Connect your backend',
  members: 'How members connect',
  setup: 'Review and set up',
  node: 'Add your first node',
  reach: 'Provider addresses',
  done: 'Done',
};

/** The slug the node role looks for by default. */
export const SETUP_BACKEND_SLUG = 'remnawave-primary';

export function isSetupStep(s: string): s is SetupStep {
  return (SETUP_STEPS as readonly string[]).includes(s);
}

type Instance = ServerSummary['instances'][number];

/** Management consent is separate. These capabilities cannot be granted by setup. */
export const supportsSetup = (
  backend: Pick<Instance, 'backend' | 'isActive' | 'writable' | 'observable'>,
) => backend.backend === 'remnawave' && backend.isActive && backend.writable && backend.observable;

export const setupReady = (
  view: Pick<BackendSetupView, 'exists' | 'state' | 'running'> | null | undefined,
) => !!view?.exists && !view.running && view.state === 'ready';

/** What is already there, read from FCP (null: not read yet). */
export interface SetupFacts {
  /** The backend this flow sets up (null: none added yet). */
  backend: { slug: string } | null;
  setup: Pick<BackendSetupView, 'exists' | 'state' | 'running'> | null;
  /** Nodes on that backend: read from it, plus nodes still on their way. */
  nodes: number | null;
  /** It has nodes, is not set up, and taking it over was not confirmed yet. */
  adoptPending?: boolean;
}

/**
 * Where the flow opens when the URL names no step: the first step not done,
 * from what is already there (a closed tab, or Getting started, resumes here).
 * Step 5 is optional, so a deployment with a node opens on it.
 */
export function resumeStep(f: SetupFacts): SetupStep {
  if (!f.backend || f.adoptPending) return 'connect';
  if (!f.setup || !f.setup.exists) return 'members';
  if (!setupReady(f.setup)) return 'setup';
  if ((f.nodes ?? 0) === 0) return 'node';
  return 'reach';
}

// --- step 2: how members connect -------------------------------------------------------------

export type MemberCardId = 'privacy' | 'ws' | 'reality';
export interface MemberCard {
  id: MemberCardId;
  /** The seeded mode it sets up (DEFAULT_MODE_SETUP). Its name is the mode
   *  catalogue's (setupNames.ts), the one Connection modes shows. */
  mode: string;
  line: string;
  /** What it needs before members get it, when it is not a node alone. */
  needs: string | null;
  recommended: boolean;
  /** A REALITY mode: it takes an SNI list. */
  reality: boolean;
}

export const MEMBER_CARDS: readonly MemberCard[] = [
  {
    id: 'privacy',
    mode: 'privacy-reality',
    line: 'Direct to a node',
    needs: null,
    recommended: true,
    reality: true,
  },
  {
    id: 'ws',
    mode: 'freedom-ws',
    line: 'Through a CDN',
    needs: 'Needs a CDN account and DNS zone.',
    recommended: false,
    reality: false,
  },
  {
    id: 'reality',
    mode: 'freedom-reality',
    line: 'Through a load balancer',
    needs: 'Needs a load balancer account.',
    recommended: false,
    reality: true,
  },
];

/** The other seeded modes, under Advanced. */
export const MORE_MODES: readonly { mode: string; line: string }[] = [
  {
    mode: 'freedom-xhttp',
    line: 'Through a load balancer',
  },
];

const REALITY_TRANSPORTS = new Set(['reality', 'xhttp-reality']);

/** The picks that take an SNI list. */
export function needsSniList(modes: readonly string[]): boolean {
  return DEFAULT_MODE_SETUP.some(
    (m) => modes.includes(m.slug) && REALITY_TRANSPORTS.has(m.shape.transport),
  );
}

/**
 * The modes the set-up run is asked for, in the seeded order: the picks, every
 * REALITY one on the SNI list.
 */
export function setupModesFor(modes: readonly string[], listSlug: string | null): ModeSetupInput[] {
  return DEFAULT_MODE_SETUP.filter((m) => modes.includes(m.slug)).map((m) => ({
    ...m,
    ws: m.ws ? { ...m.ws } : undefined,
    ...(REALITY_TRANSPORTS.has(m.shape.transport) && listSlug ? { familySlug: listSlug } : {}),
  }));
}

/** What keeps step 2 from going on, or null. */
/**
 * The picks that need a zone for node hostnames: a WebSocket node is reached
 * through its origin name (`<label>.<zone>`), and with no zone its setup stops
 * at `servers.origin_hostname_missing`.
 */
export function needsOriginDns(modes: readonly string[]): boolean {
  return DEFAULT_MODE_SETUP.some((m) => modes.includes(m.slug) && m.shape.transport === 'ws');
}

export function membersProblem(
  modes: readonly string[],
  listReady: boolean,
  originPicked: boolean,
): string | null {
  if (modes.length === 0) return 'Pick at least one way.';
  if (needsSniList(modes) && !listReady) return 'Make the SNI list first.';
  if (needsOriginDns(modes) && !originPicked) return 'Pick the zone for node hostnames.';
  return null;
}

/** The zone for node hostnames, as the set-up run takes it: only when a pick needs one. */
export function originDnsFor(
  modes: readonly string[],
  pick: { accountId: string; zoneId: string },
): { accountId: string; zoneId: string } | null {
  return needsOriginDns(modes) && pick.accountId && pick.zoneId ? { ...pick } : null;
}

/** The modes in the URL (`?modes=a,b`): known seeded slugs only, in seeded order. */
export function parseModes(raw: string): string[] {
  const asked = new Set(raw.split(',').map((s) => s.trim()));
  return DEFAULT_MODE_SETUP.map((m) => m.slug).filter((s) => asked.has(s));
}

// --- the SNI list form ------------------------------------------------------------------------

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/** A cover site as typed (`site.example` or `site.example:8443`), or why it is not one. */
export function parseCoverSite(
  text: string,
): { address: string; port: number } | { problem: string } {
  const t = text
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '');
  if (!t) return { problem: 'Enter the cover site.' };
  const m = /^([^:]+)(?::(\d{1,5}))?$/.exec(t);
  const port = m?.[2] ? Number(m[2]) : 443;
  if (!m || !HOST.test(m[1]!)) return { problem: 'Enter a host name, like site.example.' };
  if (port < 1 || port > 65535) return { problem: 'Enter a port from 1 to 65535.' };
  return { address: m[1]!, port };
}

/** The SNIs as typed, one per line or separated by commas: lowercased, no repeats. */
export function parseSnis(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,]+/)) {
    const s = raw.trim().toLowerCase().replace(/\.$/, '');
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}

/** Why the SNIs cannot be sent, or null. */
export function snisProblem(snis: readonly string[]): string | null {
  if (snis.length === 0) return 'Enter at least one SNI.';
  const bad = snis.find((s) => !HOST.test(s));
  return bad ? `${bad} is not a host name.` : null;
}

/** The new list's name and slug, from its cover site; never a slug a list already has. */
export function listNameFor(
  address: string,
  taken: readonly string[] = [],
): { label: string; slug: string } {
  const base = `first-${
    address
      .replace(/^www\./, '')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 32)
      .replace(/-+$/, '') || 'list'
  }`;
  for (let n = 1; ; n++) {
    const slug = n === 1 ? base : `${base}-${n}`;
    if (!taken.includes(slug))
      return { label: n === 1 ? 'First SNI list' : `First SNI list ${n}`, slug };
  }
}

/** How the list's checks stand, in one sentence (null: nothing to say yet). */
export function listCheckWords(counts: { ready: number; waiting: number; failing: number }): {
  line: string;
  ready: boolean;
} {
  if (counts.ready > 0)
    return {
      line:
        counts.ready === 1
          ? '1 SNI passed its check. You can go on.'
          : `${counts.ready} SNIs passed their check. You can go on.`,
      ready: true,
    };
  if (counts.waiting > 0)
    return { line: 'Checking the SNIs against the cover site…', ready: false };
  return {
    line: 'No SNI passed. The cover site must serve them over TLS 1.3: try others.',
    ready: false,
  };
}

// --- step 3: the set-up run -------------------------------------------------------------------

/** The backend set-up run's steps (convex/backendSetup.ts), in order, in words. */
export const RUN_STEPS: readonly { id: string; label: string }[] = [
  { id: 'observe', label: 'Read the backend' },
  { id: 'families', label: 'Check the SNI lists' },
  { id: 'profile', label: 'Make the profile and its transports' },
  { id: 'bind', label: 'Give each REALITY transport its SNIs' },
  { id: 'groups', label: 'Make a group per mode' },
  { id: 'placements', label: 'Connect each mode to its group' },
  { id: 'templates', label: 'Install the app templates' },
];

export type RunLineState = 'done' | 'running' | 'todo' | 'bad';

/** The run's lines from the set-up view: done up to its step, then running or stopped. */
export function runLines(
  view: Pick<BackendSetupView, 'exists' | 'state' | 'step' | 'running'> | null,
): { id: string; label: string; state: RunLineState }[] {
  const ready = view?.exists && view.state === 'ready' && !view.running;
  const at = view?.step ? RUN_STEPS.findIndex((s) => s.id === view.step) : -1;
  const stopped = !!view?.exists && !view.running && view.state !== 'ready';
  return RUN_STEPS.map((s, i) => ({
    ...s,
    state: ready
      ? 'done'
      : at < 0
        ? view?.running && i === 0
          ? 'running'
          : 'todo'
        : i < at
          ? 'done'
          : i === at
            ? stopped
              ? 'bad'
              : view?.running
                ? 'running'
                : 'todo'
            : 'todo',
  }));
}

// --- the rail --------------------------------------------------------------------------------

export interface RailFacts {
  backendName: string | null;
  /** The modes picked (step 2), by their catalogue names. */
  modeTitles: string[];
  setUp: boolean;
  nodeName: string | null;
  reached: boolean;
}

/** The rail: each step with its one-line summary once done; step 5 says it is optional. */
export function setupRail(current: SetupStep, f: RailFacts): StepDialogStep[] {
  const at = SETUP_STEPS.indexOf(current);
  const done = (s: SetupStep) => SETUP_STEPS.indexOf(s) < at;
  const summary = (s: SetupStep, words: string | null) =>
    done(s) && words ? { summary: words } : {};
  return [
    { id: 'connect', title: STEP_TITLES.connect, ...summary('connect', f.backendName) },
    {
      id: 'members',
      title: STEP_TITLES.members,
      ...summary('members', f.modeTitles.length ? f.modeTitles.join(', ') : null),
    },
    { id: 'setup', title: STEP_TITLES.setup, ...summary('setup', f.setUp ? 'set up' : null) },
    { id: 'node', title: STEP_TITLES.node, ...summary('node', f.nodeName) },
    {
      id: 'reach',
      title: STEP_TITLES.reach,
      note: 'optional',
      ...summary('reach', f.reached ? 'fronted' : 'later'),
    },
  ];
}

// --- done --------------------------------------------------------------------------------------

/** What Done says about the default mode. */
export function doneWords(
  r: { served: boolean; changed: boolean } | null,
  modeName: string | null,
): string {
  if (!r) return 'Picking the default mode…';
  if (r.served && !modeName) return 'The default mode is set. See Connection modes for details.';
  if (!r.served) return 'No mode is served yet. New members get the first one a node serves.';
  return r.changed
    ? `New members get ${modeName}: it is the default now.`
    : `New members get ${modeName}.`;
}

// --- opening on its own ------------------------------------------------------------------------

export const SETUP_PATH = '/admin/setup';

/** Whether Set up FCP opens on its own now: no backend yet, not seen in this tab, not open already. */
export function shouldAutoOpenSetup(i: {
  pathname: string;
  seen: boolean;
  backends: number | null;
}): boolean {
  return !i.seen && i.backends === 0 && i.pathname !== SETUP_PATH;
}
