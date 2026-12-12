import type { NodeIntentView, NodeView } from '../../../../../shared/contracts/servers';
import type { PillKind } from '../ui/parts';
import { originSentence } from '../../edges/lib/statusWords';
import { matrixRank, type MatrixRow } from './waysWords';
import { intentNeverReached, nodeWords, stageWords } from './words';

interface Service {
  kind: PillKind;
  label: string;
  verdict: string;
  next?: 'checks' | 'transports' | 'overview' | 'remove' | 'activity';
}

type Origin = Parameters<typeof originSentence>[0];

interface Evidence {
  origin: Origin | null;
  checks: readonly MatrixRow[];
  warnings: boolean;
  incomplete: boolean;
}

/** Backend connectivity, publication and the latest app and country checks are distinct signals. */
export function serviceStatus(
  { origin, checks, warnings, incomplete }: Evidence,
  node?: NodeView,
  intent?: NodeIntentView | null,
  restarting = false,
): Service {
  if (intent?.retirement) {
    const waiting = intent.retirement.stage === 'needs_admin';
    return {
      kind: waiting ? 'warn' : 'muted',
      label: waiting
        ? 'Retirement requested'
        : intent.retirement.stage === 'retired'
          ? 'Retired'
          : 'Retiring',
      verdict: stageWords(intent).sentence,
      next: 'overview',
    };
  }
  if (intent?.maintenance)
    return {
      kind: 'muted',
      label: 'Maintenance',
      verdict: stageWords(intent).sentence,
      next: 'overview',
    };
  if (node?.isDisabled)
    return {
      kind: 'muted',
      label: 'Disabled',
      verdict: 'Members cannot connect through this node until it is turned on again.',
      next: 'remove',
    };
  if (node && !node.online) {
    const never = !!intent && intentNeverReached(intent);
    if (restarting)
      return {
        kind: 'busy',
        label: never ? 'Setting up' : 'Restarting',
        verdict: never
          ? 'Wait for the node role to finish setup.'
          : 'Wait for the change to finish, then check the backend again.',
      };
    return {
      kind: 'bad',
      label: never ? 'Never reached' : 'Unreachable',
      verdict: never
        ? nodeWords(node, { neverReached: true }).sentence
        : 'The backend lost contact. Check the machine, its address and port, then refresh the backend.',
    };
  }
  if (
    intent &&
    (intent.state === 'blocked' ||
      intent.stage !== 'live' ||
      intent.disposition !== 'live' ||
      intent.protection?.state === 'needs_you')
  ) {
    const approval =
      intent.stage === 'awaiting_approval' ||
      intent.stage === 'candidates_verified' ||
      intent.protection?.need === 'node_not_approved';
    const state = stageWords(intent);
    return {
      kind: state.dot === 'red' ? 'bad' : 'warn',
      label:
        state.dot === 'red'
          ? 'Stopped'
          : approval
            ? 'Review needed'
            : intent.stage === 'live'
              ? 'Needs attention'
              : 'Setting up',
      verdict:
        approval &&
        state.dot !== 'red' &&
        intent.stage !== 'live' &&
        intent.mode.shape.fronting === 'direct'
          ? 'Review the addresses before releasing this node to members.'
          : state.sentence,
      next: 'overview',
    };
  }
  if (node && !node.profile)
    return {
      kind: 'warn',
      label: 'No config profile',
      verdict: 'Assign a config profile on the backend before this node can serve members.',
    };
  if (node && !node.transports.length)
    return {
      kind: 'warn',
      label: 'No transport',
      verdict: 'Add a transport to the profile so members have a way to connect.',
      next: 'transports',
    };
  if (intent && !intent.modeEnabled)
    return {
      kind: 'warn',
      label: 'Mode off',
      verdict: 'Members cannot select this mode.',
      next: 'overview',
    };
  if (origin && (origin.dot !== 'green' || origin.kind !== 'protected')) {
    const kind = (
      { red: 'bad', amber: 'warn', grey: 'muted', blue: 'busy', green: 'info' } as const
    )[origin.dot];
    return {
      kind,
      label:
        kind === 'bad'
          ? 'Down'
          : kind === 'busy'
            ? 'Setting up'
            : kind === 'muted'
              ? 'Off'
              : 'Needs attention',
      verdict: originSentence(origin, { onNode: true }),
      next: origin.code === 'rotation_failed' ? 'activity' : 'overview',
    };
  }
  const failing = checks.find((r) => matrixRank(r) >= 2);
  if (failing) {
    const app = failing.app.verdict?.tone;
    return {
      kind: 'warn',
      label: 'Degraded',
      verdict:
        app === 'bad' || app === 'warn'
          ? `The app check found a problem with ${failing.name}.`
          : `Some networks could not reach ${failing.name}.`,
      next: 'checks',
    };
  }
  const verdict = node
    ? nodeWords(node).sentence
    : origin
      ? originSentence(origin, { onNode: true })
      : 'Address status is unavailable.';
  if (incomplete || (!node && !origin)) return { kind: 'muted', label: 'Partial status', verdict };
  if (warnings) return { kind: 'warn', label: 'Needs attention', verdict, next: 'overview' };
  return { kind: 'ok', label: node ? 'Online' : 'In use', verdict };
}
