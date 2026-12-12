/**
 * Add a backend (../components/AddBackendDialog.svelte), its steps and words
 * (pure; unit-tested in addBackendWords.test.ts).
 *
 *   Connect        the type (the rail's toggle), a name, the address and its
 *                  secret; the rest under Advanced
 *   Check          FCP reaches it, adds it, and reads its nodes
 *   Set up modes   a Remnawave panel only: the setup form (SetupForm.svelte)
 *
 * Exports:
 *   addBackendSteps(type, state) -> the rail's steps with their done summaries
 *   CHECK_LINE_LABELS, checkLines(state) -> the Check step's three lines
 *   ADD_BACKEND_WORDS
 */
import type { BackendId } from '../../../../../shared/contracts/backends';
import type { StepDialogStep } from '../ui/parts';

export interface ConnectionProgress {
  type: BackendId;
  status: AddBackendState;
  reviewing: boolean;
  slug: string | null;
}

/** What the Check step has done so far. */
export interface AddBackendState {
  name: string;
  test:
    | { phase: 'idle' | 'running' }
    | { phase: 'ok'; keyCount: number }
    | { phase: 'failed'; error: string };
  /** Saved as a backend. */
  added: 'no' | 'running' | 'yes' | 'failed';
  /** Its nodes read once after it was added (a Remnawave panel only). */
  read: { phase: 'idle' | 'running' | 'failed' } | { phase: 'done'; nodes: number };
  /** Setting it up: not started, running, done. */
  setup: 'idle' | 'running' | 'done';
}

export const TYPE_WORDS: Record<BackendId, string> = {
  remnawave: 'Remnawave panel',
  outline: 'Outline',
};

const plural = (n: number, one: string, many: string) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** The rail: Connect, Check and, for a Remnawave panel, Set up modes, each with its summary once done. */
export function addBackendSteps(type: BackendId, s: AddBackendState): StepDialogStep[] {
  const checked =
    s.read.phase === 'done'
      ? `reachable · ${plural(s.read.nodes, 'node', 'nodes')}`
      : s.test.phase === 'ok'
        ? 'reachable'
        : undefined;
  const steps: StepDialogStep[] = [
    { id: 'connect', title: 'Connect', summary: `${TYPE_WORDS[type]} · ${s.name.trim()}` },
    { id: 'check', title: 'Check', summary: checked },
  ];
  if (type === 'remnawave')
    steps.push({
      id: 'setup',
      title: 'Set up modes',
      note: 'can wait',
      summary: s.setup === 'done' ? 'set up' : undefined,
    });
  return steps;
}

export type CheckLineState = 'done' | 'running' | 'todo' | 'bad';
export interface CheckLine {
  id: 'reach' | 'add' | 'read';
  state: CheckLineState;
  label: string;
  /** A short fact at the right ("1,284 keys"), or why it failed. */
  fact: string | null;
}

export const CHECK_LINE_LABELS = {
  reach: 'FCP reaches it',
  add: 'Added to FCP',
  read: 'Read its nodes',
} as const;

/** The Check step's lines: reach it, add it, read its nodes (a Remnawave panel only). */
export function checkLines(type: BackendId, s: AddBackendState): CheckLine[] {
  const t = s.test;
  const lines: CheckLine[] = [
    {
      id: 'reach',
      label: CHECK_LINE_LABELS.reach,
      state:
        t.phase === 'ok'
          ? 'done'
          : t.phase === 'failed'
            ? 'bad'
            : t.phase === 'running'
              ? 'running'
              : 'todo',
      // A Remnawave panel does not report its key count cheaply (it answers 0): no figure.
      fact:
        t.phase === 'ok'
          ? type === 'outline'
            ? plural(t.keyCount, 'key', 'keys')
            : null
          : t.phase === 'failed'
            ? t.error
            : null,
    },
    {
      id: 'add',
      label: CHECK_LINE_LABELS.add,
      state:
        s.added === 'yes'
          ? 'done'
          : s.added === 'failed'
            ? 'bad'
            : s.added === 'running'
              ? 'running'
              : 'todo',
      fact: null,
    },
  ];
  if (type === 'remnawave') {
    const r = s.read;
    lines.push({
      id: 'read',
      label: CHECK_LINE_LABELS.read,
      state:
        r.phase === 'done'
          ? 'done'
          : r.phase === 'failed'
            ? 'bad'
            : r.phase === 'running'
              ? 'running'
              : 'todo',
      fact:
        r.phase === 'done'
          ? plural(r.nodes, 'node', 'nodes')
          : r.phase === 'failed'
            ? ADD_BACKEND_WORDS.readLater
            : null,
    });
  }
  return lines;
}

export const ADD_BACKEND_WORDS = {
  title: 'Add a backend',
  connect: {
    remnawave: {
      heading: 'Connect your Remnawave panel',
      description: 'Enter the address and token to test access. This test saves nothing.',
    },
    outline: {
      heading: 'Connect your Outline server',
      description: 'Test the API URL from Outline Manager before saving.',
    },
  },
  adoption:
    'FCP keeps the profile, nodes and keys and takes over changes. It can rename existing groups. Setup stops if a group would lose a transport in use. FCP replaces the app templates, so some members may need to pick their server again after refresh.',
  setup: {
    heading: 'Choose connection modes',
    description: 'Keep the modes this backend will serve. Each gets a transport and a group.',
  },
  setupDone: {
    made: 'Profile and groups ready',
    adopted: 'Adopted with the existing profile',
    next: 'Open Nodes to add a machine or check existing nodes.',
  },
  railNote: 'You can review access before saving.',
  addedNote: 'Backend saved. You can finish setup from Nodes.',
  readLater: 'FCP reads it again within ten minutes',
} as const;
