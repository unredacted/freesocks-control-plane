import type { NodeIntentView, NodeView } from '../../../../../shared/contracts/servers';
import type { PillKind } from '../ui/parts';
import {
  attentionFactsLine,
  attentionHeading,
  type AttentionItem,
} from '../../edges/lib/attention';
import { originSentence } from '../../edges/lib/statusWords';
import { matrixRank, type MatrixRow } from './waysWords';
import type { ModeGroup } from './transportRows';
import { intentNeverReached, nodeWords, stageWords } from './words';

interface Service {
  kind: PillKind;
  label: string;
  verdict: string;
  /** The Overview alert already carries this diagnosis and its acknowledgment. */
  alert?: AttentionItem;
  repair?: 'groups' | 'rendering';
  next?: 'ways' | 'checks' | 'transports' | 'overview' | 'remove' | 'activity';
}

type Origin = Parameters<typeof originSentence>[0];

interface Evidence {
  origin: Origin | null;
  edgeItems?: readonly AttentionItem[];
  checks: readonly MatrixRow[];
  groups?: readonly ModeGroup[];
  backend?: string;
  canWrite?: boolean;
  warnings: boolean;
  incomplete: boolean;
}

/** Backend connectivity, publication and the latest app and country checks are distinct signals. */
export function serviceStatus(
  { origin, edgeItems, checks, warnings, incomplete, groups, backend, canWrite }: Evidence,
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
          : 'Member connections may drop briefly. Wait for the restart, then refresh the backend.',
      };
    return {
      kind: 'bad',
      label: never ? 'Never reached' : 'Unreachable',
      verdict: never
        ? nodeWords(node, { neverReached: true }).sentence
        : 'The backend lost contact. Members may be unable to connect. Check the machine, its address and port, then refresh the backend.',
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
      verdict:
        'Members cannot use this node yet. Open the node on the backend, assign a profile and select the transports it should serve.',
    };
  if (node && !node.transports.length)
    return {
      kind: 'warn',
      label: 'No transport',
      verdict: node.profile?.transportCount
        ? 'Members have no way in. Select a transport from this profile on the backend.'
        : 'Members have no way in. Add a transport to the profile, then assign it to this node on the backend.',
      next: 'transports',
    };
  if (intent && !intent.modeEnabled)
    return {
      kind: 'warn',
      label: 'Mode off',
      verdict: 'Members cannot select this mode.',
      next: 'overview',
    };
  if (node && origin?.delivery.kind === 'dark') {
    const rendering = ['render_disabled', 'render_off'].includes(origin.delivery.code ?? '');
    return {
      kind: 'bad',
      label: 'New configurations unavailable',
      verdict:
        (rendering ? 'Rendering is off. ' : '') + 'Existing clients keep their last configuration.',
      ...(rendering && origin.published ? { repair: 'rendering' } : { next: 'ways' }),
    };
  }
  const rows = groups?.flatMap((g) => g.rows) ?? [];
  const missing = rows.filter((r) => r.unassigned);
  if (missing.length && missing.length === rows.length) {
    const where = backend ? ' on ' + backend : '';
    const subject = missing.length === 1 ? 'this transport' : 'these transports';
    return {
      kind: 'warn',
      label: 'No group assigned',
      verdict:
        'Members cannot use ' +
        subject +
        '. ' +
        (canWrite
          ? 'Assign ' + (missing.length === 1 ? 'it' : 'them') + ' to a mode group' + where + '.'
          : 'Ask a backend administrator to add ' + subject + ' to a mode group' + where + '.'),
      repair: 'groups',
    };
  }
  // The origin projects its highest-ranked alert as a status. The same
  // compatibility warning also has a detailed, dismissible row on Overview.
  // Keep independent outages and check failures visible even after review.
  const compatibility =
    origin?.kind === 'needs-you' &&
    !origin.runId &&
    origin.dot === 'amber' &&
    origin.code === 'reality_refuses_clients'
      ? edgeItems?.find((item) => item.kind === origin.code && item.severity === 'warning')
      : undefined;
  if (compatibility && origin?.offline)
    return {
      kind: 'bad',
      label: 'Address offline',
      verdict: originSentence({ ...origin, code: 'offline' }, { onNode: true }),
      next: 'ways',
    };
  if (!compatibility && origin && (origin.dot !== 'green' || origin.kind !== 'protected')) {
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
  if (node && incomplete)
    return {
      kind: 'muted',
      label: 'Partial status',
      verdict: 'Member delivery is unknown. Check the missing readings below.',
    };
  if (rows.length && rows.every((r) => r.reach === 'none' && !r.extraMode && !r.unassigned))
    return {
      kind: 'warn',
      label: 'No member address',
      verdict: rows.some((r) => r.frontNode)
        ? 'This mode needs fronting before members receive addresses.'
        : 'Members have no active address. Review the addresses on each transport.',
      next: 'transports',
    };
  if (origin?.delivery.kind === 'degraded')
    return {
      kind: 'warn',
      label: 'Delivery interrupted',
      verdict: 'A sample configuration failed. Some members may be unable to refresh.',
      next: 'ways',
    };
  if (intent?.appCheck?.state === 'failed' && !checks.some((r) => r.app.verdict))
    return {
      kind: 'warn',
      label: 'Degraded',
      verdict: 'The last app check failed. Review the result before confirming member access.',
      next: 'checks',
    };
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
  if (incomplete || (!node && !origin))
    return { kind: 'muted', label: 'Partial status', verdict: 'Member delivery is unknown.' };
  if (missing.length)
    return {
      kind: 'warn',
      label: 'Some transports unassigned',
      verdict:
        'Members cannot use ' +
        missing.map((r) => r.title).join(', ') +
        ' until assigned to a mode group.',
      repair: 'groups',
    };
  if (compatibility)
    return {
      kind: 'warn',
      label: attentionHeading(compatibility).label,
      verdict: attentionFactsLine(compatibility) || 'Some apps may fail to connect.',
      alert: compatibility,
      next: 'overview',
    };
  if (warnings)
    return {
      kind: 'warn',
      label: 'Needs attention',
      verdict: 'Review the issues affecting this node before changing service.',
      next: 'overview',
    };
  if (!node)
    return {
      kind: 'info',
      label: 'Manual setup',
      verdict:
        'You distribute client settings by hand. FCP does not update subscriptions for this node.',
      next: 'ways',
    };
  if (origin?.delivery.kind === 'serving')
    return {
      kind: 'ok',
      label: 'Fronted delivery',
      verdict: 'Members receive published addresses through their subscriptions.',
      next: 'ways',
    };
  if (rows.some((r) => r.reach === 'direct' && r.dot === 'green'))
    return {
      kind: 'ok',
      label: 'Direct delivery',
      verdict:
        'Members can receive a direct address. Check app and country results for connection problems.',
      next: 'checks',
    };
  return {
    kind: 'muted',
    label: 'Delivery unconfirmed',
    verdict: 'Review transport assignments and address availability.',
    next: 'transports',
  };
}
