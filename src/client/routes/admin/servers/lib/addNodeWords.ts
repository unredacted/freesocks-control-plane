/**
 * "Add a node" in one flow (components/AddNodeDialog.svelte, docs/servers.md
 * "Add a node"), the pure half: how members reach the node, which steps that
 * gives, and the done page's next steps. Unit-tested in addNodeWords.test.ts;
 * the words are scanned by src/client/lib/adminCopy.test.ts.
 *
 *   serves   How members reach it: direct, behind fronts, or both; then the
 *            mode when that answer leaves more than one
 *   name     the node's name (and a public IPv4 behind NAT)
 *   run      install it
 *   online   activation, up to the machine check (a direct node to members)
 *   front    behind fronts only: Front a node's Where, Review and Run, with
 *            this node already picked (edges/simple/FrontNodeDialog.svelte `frame`)
 *   done     what members get now, and what to do next
 *
 * A node serves one mode, and a direct mode's approval never covers fronted
 * addresses (`edge.node_mode_direct`). So "Both" is two nodes: this flow sets
 * up the direct one, and its done page starts the one behind fronts.
 *
 * Exports:
 *   Reach / REACHES / isReach            the three answers
 *   reachOfShape(shape)                  a mode's own answer: 'direct' | 'fronted'
 *   servable(mode)                       a mode placed in a pool (it can reach members)
 *   modesFor(reach, modes)               the modes an answer offers ('both': the direct ones)
 *   reachChoices(modes)                  the three cards, each usable or with why not
 *   resolveReach(param, mode, modes)     the answer the step opens on
 *   addNodeSteps({ fronted, framed })    this node's steps (another flow's rail keeps the first four)
 *   ADD_NODE_TITLES                      each step's title on the rail
 *   stepNote(step, steps)                "Install, 3 of 6": the place shown on an outer rail
 *   doneWords(input) / doneNextSteps(input)  the done page
 */
import type { ModeSetupView } from '../../../../../shared/contracts/servers';
import { edgesPaths } from '../../edges/lib/routes';
import type { AddNodeStep } from './addNodeFlow';
import { serversPaths } from './routes';

export type Reach = 'direct' | 'fronted' | 'both';
export const REACHES: readonly Reach[] = ['direct', 'fronted', 'both'];
export const isReach = (s: string | null | undefined): s is Reach =>
  (REACHES as readonly string[]).includes(s ?? '');

type ModeLike = Pick<ModeSetupView, 'slug' | 'shape' | 'placement'>;

/** A mode's own answer: anything not direct reaches members through fronts. */
export const reachOfShape = (shape: { fronting: string }): 'direct' | 'fronted' =>
  shape.fronting === 'direct' ? 'direct' : 'fronted';

/** A mode the backend cannot place yet would never reach members. */
export const servable = (m: Pick<ModeSetupView, 'placement'>): boolean => m.placement === 'bound';

/** The modes an answer offers, servable or not ('both' sets up its direct node first). */
export function modesFor<M extends ModeLike>(reach: Reach, modes: readonly M[]): M[] {
  const want = reach === 'fronted' ? 'fronted' : 'direct';
  return modes.filter((m) => reachOfShape(m.shape) === want);
}

export const REACH_WORDS = {
  heading: 'How will members reach it?',
  lead: 'You can add more ways later.',
  direct: {
    title: 'Direct',
    line: 'Members connect to the node’s own address, the fastest way on open networks.',
  },
  fronted: {
    title: 'Behind fronts',
    line: 'Members connect to provider addresses that forward to the node, so its own address stays hidden.',
  },
  both: {
    title: 'Both',
    line: 'Two nodes: the direct one now, and the one behind fronts from the done page.',
  },
  noMode: 'No mode for this is in a pool on this backend.',
  bothNeeds: 'Needs a direct mode and a mode behind fronts in pools.',
  pickMode: 'Which mode?',
  pickModeLead: 'Members choose the mode when they connect.',
  frontedNext: 'After it installs, you choose provider locations and review the costs.',
  bothNext: 'This is the direct node. The done page starts the one behind fronts.',
} as const;

export interface ReachChoice {
  id: Reach;
  title: string;
  line: string;
  available: boolean;
  /** Why it cannot be picked, or null. */
  why: string | null;
}

/** The three cards of the first step, from the backend's modes. */
export function reachChoices(modes: readonly ModeLike[]): ReachChoice[] {
  const placed = modes.filter(servable);
  const direct = placed.some((m) => reachOfShape(m.shape) === 'direct');
  const fronted = placed.some((m) => reachOfShape(m.shape) === 'fronted');
  return [
    {
      id: 'direct',
      ...REACH_WORDS.direct,
      available: direct,
      why: direct ? null : REACH_WORDS.noMode,
    },
    {
      id: 'fronted',
      ...REACH_WORDS.fronted,
      available: fronted,
      why: fronted ? null : REACH_WORDS.noMode,
    },
    {
      id: 'both',
      ...REACH_WORDS.both,
      available: direct && fronted,
      why: direct && fronted ? null : REACH_WORDS.bothNeeds,
    },
  ];
}

/**
 * The answer the first step opens on: the URL's when it can still be picked,
 * else the chosen mode's own, else the only one there is (never "Both" on its own).
 */
export function resolveReach(
  param: string | null | undefined,
  mode: ModeLike | null,
  modes: readonly ModeLike[],
): Reach | null {
  const choices = reachChoices(modes);
  if (isReach(param) && choices.find((c) => c.id === param)?.available) return param;
  if (mode) return reachOfShape(mode.shape);
  const open = choices.filter((c) => c.available && c.id !== 'both');
  return open.length === 1 ? open[0]!.id : null;
}

export const ADD_NODE_TITLES: Record<AddNodeStep, string> = {
  serves: 'How members reach it',
  name: 'Name',
  run: 'Install',
  online: 'Activation',
  front: 'Fronts',
  done: 'Done',
};

/**
 * This node's steps. A node behind fronts gets Fronts after Activation; the
 * flow on its own ends on Done. Inside another flow (Set up FCP) the first
 * four only: that flow fronts the node and has its own Done.
 */
export function addNodeSteps(o: { fronted: boolean; framed: boolean }): AddNodeStep[] {
  const steps: AddNodeStep[] = ['serves', 'name', 'run', 'online'];
  if (o.framed) return steps;
  if (o.fronted) steps.push('front');
  steps.push('done');
  return steps;
}

/** "Install, 3 of 6": this flow's place, as the note on an outer flow's rail. */
export function stepNote(step: AddNodeStep, steps: readonly AddNodeStep[]): string {
  const at = steps.indexOf(step);
  return at < 0 ? ADD_NODE_TITLES[step] : `${ADD_NODE_TITLES[step]}, ${at + 1} of ${steps.length}`;
}

export interface DoneInput {
  reach: Reach | null;
  fronted: boolean;
  /** Members get the node now (activation live, nothing holding it). */
  live: boolean;
  nodeName: string;
  modeName: string;
  backendName: string;
}

/** The done page's heading and its one line. */
export function doneWords(i: DoneInput): { heading: string; line: string } {
  if (i.live)
    return {
      heading: `${i.nodeName} is ready`,
      line: `Members can now use ${i.modeName} through ${i.nodeName} on ${i.backendName}.`,
    };
  return {
    heading: i.fronted ? 'Fronts set up' : `${i.nodeName} is set up`,
    line: i.fronted
      ? 'Members get the node once its last checks pass, as its page shows.'
      : 'Members get the node once you approve it on its page.',
  };
}

export interface NextStep {
  id: 'second' | 'addresses' | 'location' | 'node' | 'countries';
  title: string;
  line: string;
  /** Where it goes; null: the dialog itself starts it (the second node of "Both"). */
  href: string | null;
}

export interface NextInput {
  reach: Reach | null;
  fronted: boolean;
  nodeUuid: string | null;
  backend: string;
}

/** What to do next, in order: the second node of "Both" first. */
export function doneNextSteps(i: NextInput): NextStep[] {
  const out: NextStep[] = [];
  if (i.reach === 'both' && !i.fronted)
    out.push({
      id: 'second',
      title: 'Add the node behind fronts',
      line: 'Members in censored countries reach it through provider addresses.',
      href: null,
    });
  const node = (opts: { tab?: string; wayAction?: 'location' } = {}) =>
    i.nodeUuid ? serversPaths.node(i.nodeUuid, { backend: i.backend, ...opts }) : null;
  if (i.fronted) {
    const addresses = node({ tab: 'ways' });
    if (addresses)
      out.push({
        id: 'addresses',
        title: 'See its addresses',
        line: 'The Addresses tab shows each front and where it is blocked.',
        href: addresses,
      });
    const location = node({ tab: 'ways', wayAction: 'location' });
    if (location)
      out.push({
        id: 'location',
        title: 'Add a location',
        line: 'A second provider location gives members a backup.',
        href: location,
      });
  } else {
    const page = node();
    if (page)
      out.push({
        id: 'node',
        title: 'Open the node',
        line: 'Its Status tab shows people online and its checks.',
        href: page,
      });
  }
  out.push({
    id: 'countries',
    title: 'Set country preferences',
    line: 'Choose which locations members in each censored country get first.',
    href: edgesPaths.countries(),
  });
  return out;
}
