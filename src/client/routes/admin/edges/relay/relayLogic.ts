/**
 * Pure display logic of the per-origin page (no Svelte, unit-tested in
 * relayLogic.test.ts). What members get (delivery) is the server's judgement,
 * worded by ../lib/statusWords.ts.
 *
 * Exports:
 *   suspicionChip(suspicion)         the detector chip of the header (null = nothing to say)
 *   tupleLine                        Host tuples of the quarantine resolver
 *   highlightedColumn(match)         which recorded binding the live Host matches
 *   MATCH_WORDS                      the match verdict in words
 *   recommendKeep(listeners)         the binding every inspected listener agrees on, or null
 *   justificationText(input)         the generated (editable) resolve reason, capped at 200 chars
 *   edgeAddress(edge)                the one address an edge is known by
 *   operatorFactsRows(edge)          "what FCP saw" for a needs-operator edge
 *   rotationDurationMs(rotation, now)
 *   rotationOutcomeWords(rotation)   a run's result in a word or two (a publish held back by the pool says why)
 *   replaceAutoWords(pick, spare)    what Automatic would use for a replacement, in words
 *   relayProbeTargetKeys(relayId, edges)       the probe targets that belong to this origin
 *   originKindWords / hostModeWords / matchRuleWords / originTransportWords
 */
import type { z } from 'zod';
import type {
  EdgeAdmin,
  EdgeRotationAdmin,
  HostMode,
  HostTuple,
  ListenerMatchRule,
  ListenerOriginTransport,
  QuarantineView,
  OriginAdmin,
  RelaySuspicion,
} from '@shared/contracts/edges';
import { codeExplain, codeLabel, humanizeCode, type Tone } from '@client/lib/edgeCodes';
import type { KeyValueRow } from '../lib/types';

// --- detector --------------------------------------------------------------------------------

type Suspicion = z.infer<typeof RelaySuspicion>;
export interface SuspicionChip {
  label: string;
  tone: Tone;
  title: string;
}
const HINT_WORDS: Record<Suspicion['hintLevel'], string> = {
  none: 'no evidence yet',
  reports: 'member reports',
  probes: 'probes',
  corroborated: 'member reports and probes',
};
export const hintLevelWords = (level: Suspicion['hintLevel']): string => HINT_WORDS[level];

export function suspicionChip(s: Suspicion | null | undefined): SuspicionChip | null {
  if (!s) return null;
  if (s.state === 'suspected') {
    const where =
      s.scope === 'regional' && s.countries.length > 0
        ? ` in ${s.countries.map((c) => c.code).join(', ')}`
        : '';
    if (s.veto) {
      return {
        label: `Block suspected, held: ${codeLabel(s.veto)}`,
        tone: 'warning',
        title: `${codeExplain(s.veto)} Evidence: ${HINT_WORDS[s.hintLevel]}${where}.`,
      };
    }
    return {
      label: `Block suspected${where}`,
      tone: 'danger',
      title: `Evidence: ${HINT_WORDS[s.hintLevel]}.`,
    };
  }
  if (s.veto) {
    return { label: codeLabel(s.veto), tone: 'muted', title: codeExplain(s.veto) };
  }
  return null;
}

// --- quarantine resolver ---------------------------------------------------------------------

type Tuple = HostTuple;
export type QuarantineListener = QuarantineView['listeners'][number];
export type QuarantineMatch = QuarantineListener['match'];

export function tupleLine(t: Tuple | null | undefined): string {
  if (!t) return '';
  return `${t.address}:${t.port}`;
}
export function highlightedColumn(match: QuarantineMatch): 'previous' | 'current' | null {
  return match === 'previous' || match === 'current' ? match : null;
}
export const MATCH_WORDS: Record<QuarantineMatch, string> = {
  previous: 'The backend serves the previous binding',
  current: 'The backend serves the current binding',
  neither: 'The backend serves something else',
  absent: 'The backend has no Host for this transport',
  unknown: 'Not inspected yet',
};
export function matchTone(match: QuarantineMatch): Tone {
  if (match === 'previous' || match === 'current') return 'success';
  if (match === 'unknown') return 'muted';
  return 'danger';
}

/** The binding every inspected listener agrees on; null when mixed, unknown or nothing matches. */
export function recommendKeep(listeners: QuarantineListener[]): 'previous' | 'current' | null {
  if (listeners.length === 0) return null;
  const first = highlightedColumn(listeners[0]!.match);
  if (!first) return null;
  return listeners.every((l) => l.match === first) ? first : null;
}

export const REASON_MAX = 200;
export function justificationText(input: {
  keep: 'previous' | 'current';
  listeners: QuarantineListener[];
  inspectedAt: string | null;
}): string {
  const { keep, listeners, inspectedAt } = input;
  const agree = listeners.filter((l) => l.match === keep).map((l) => l.listenerKey);
  const differ = listeners
    .filter((l) => l.match !== keep && l.match !== 'unknown')
    .map((l) => l.listenerKey);
  let text: string;
  if (!inspectedAt) {
    text = `Keep ${keep} binding. The backend was not inspected before this decision.`;
  } else if (agree.length > 0 && differ.length === 0) {
    text = `Keep ${keep} binding. The backend serves it for ${agree.join(', ')} (inspected ${inspectedAt.slice(0, 16)}Z).`;
  } else if (agree.length > 0) {
    text = `Keep ${keep} binding. The backend serves it for ${agree.join(', ')}, not for ${differ.join(', ')} (inspected ${inspectedAt.slice(0, 16)}Z).`;
  } else {
    text = `Keep ${keep} binding by operator decision. The backend does not serve it for any transport (inspected ${inspectedAt.slice(0, 16)}Z).`;
  }
  return text.length <= REASON_MAX ? text : `${text.slice(0, REASON_MAX - 1).trimEnd()}.`;
}

// --- edges / rotations ---------------------------------------------------------------------------

export function edgeAddress(edge: Pick<EdgeAdmin, 'addresses'>): string {
  const a = edge.addresses;
  return a.hostname ?? a.v4 ?? a.v6 ?? '';
}

const DELETE_STATE_WORDS: Record<EdgeAdmin['resources'][number]['deleteState'], string> = {
  present: 'still there',
  delete_requested: 'delete requested, not confirmed',
  confirmed_gone: 'confirmed gone',
};

/** "What FCP saw" before it parked an edge for the operator. */
/**
 * The one fix an address's state calls for, shown as the drawer's button
 * (EdgeActionsMenu): a parked one is destroyed at the provider (or, with
 * nothing left there, forgotten); one in use is replaced; a ready spare is
 * put in use; a failed delete is retried. Null: nothing to fix.
 */
export type EdgeFix = 'destroy' | 'forget' | 'replace' | 'publish' | 'retry_destroy';
export function edgePrimaryFix(
  edge: Pick<EdgeAdmin, 'status' | 'publication' | 'resources'>,
): EdgeFix | null {
  if (edge.status === 'needs_operator')
    return edge.resources.every((r) => r.deleteState === 'confirmed_gone') ? 'forget' : 'destroy';
  if (edge.publication === 'published') return 'replace';
  if (edge.publication === 'unpublished' && edge.status === 'active') return 'publish';
  if (['destroying', 'failed', 'cancelled'].includes(edge.status)) return 'retry_destroy';
  return null;
}

export function operatorFactsRows(edge: EdgeAdmin): KeyValueRow[] {
  const rows: KeyValueRow[] = [];
  if (edge.failure) {
    rows.push({ label: 'Stopped at step', value: humanizeCode(edge.failure.step) });
    if (edge.failure.code) rows.push({ label: 'Because', value: codeLabel(edge.failure.code) });
    if (edge.failure.status !== undefined)
      rows.push({ label: 'Provider answered', value: `HTTP ${edge.failure.status}` });
  }
  rows.push({ label: 'Destroy attempts', value: edge.destroyAttempts });
  if (edge.currentOp)
    rows.push({
      label: 'Unfinished call',
      value: `${humanizeCode(edge.currentOp.kind)}, attempt ${edge.currentOp.attempt}`,
    });
  for (const r of edge.resources) {
    rows.push({
      label: `${humanizeCode(r.kind)} (${r.ownership === 'adopted' ? 'imported' : 'created by FCP'})`,
      value: DELETE_STATE_WORDS[r.deleteState],
      hint: r.resourceId,
    });
  }
  if (!edge.managed)
    rows.push({
      label: 'Managed',
      value: 'No. FCP only observes this address and never destroys it.',
    });
  return rows;
}

export function rotationDurationMs(
  r: Pick<EdgeRotationAdmin, 'startedAt' | 'finishedAt'>,
  now: number = Date.now(),
): number {
  const end = r.finishedAt ? new Date(r.finishedAt).getTime() : now;
  return Math.max(0, end - new Date(r.startedAt).getTime());
}

export function rotationOutcomeWords(
  r: Pick<EdgeRotationAdmin, 'terminal' | 'outcome' | 'reason'> &
    Partial<Pick<EdgeRotationAdmin, 'standbyReason'>>,
): string {
  if (!r.terminal) return 'Running';
  const outcome = r.outcome ? humanizeCode(r.outcome) : 'Finished';
  const why = r.standbyReason ?? r.reason;
  return why ? `${outcome}: ${codeLabel(why)}` : outcome;
}

/**
 * What Automatic would use for a replacement (the dry run's `wouldSelect`), in
 * words: the tested spare it switches to, or where it creates a new address.
 */
export function replaceAutoWords(
  w: { standbyEdgeId: string | null; accountName: string | null; locationLabel: string | null },
  spare: { name: string; place: string | null } | null,
): string | null {
  if (w.standbyEdgeId)
    return `Automatic uses the tested spare ${spare?.name ?? ''}${spare?.place ? ` in ${spare.place}` : ''}.`;
  if (w.accountName)
    return `Automatic creates a new address in ${w.locationLabel ? `${w.locationLabel} (${w.accountName})` : w.accountName}.`;
  return null;
}

export function relayProbeTargetKeys(
  relayId: string,
  edges: Array<Pick<EdgeAdmin, 'id'>>,
): Set<string> {
  return new Set([`relay:${relayId}`, ...edges.map((e) => `edge:${e.id}`)]);
}

// --- words ---------------------------------------------------------------------------------------

export const ORIGIN_KIND_WORDS: Record<OriginAdmin['origin']['kind'], string> = {
  'panel-node': 'A node on a backend',
  'backend-server': 'A whole backend',
  manual: 'Described by hand',
};

export const HOST_MODE_WORDS: Record<HostMode, { label: string; explain: string }> = {
  fcp: {
    label: 'FCP writes the Hosts',
    explain:
      'FCP creates, switches and deletes the backend Hosts members use. Replacements need no backend work from you.',
  },
  operator: {
    label: 'You write the Hosts',
    explain:
      "FCP never writes to the backend. You apply the Hosts plan yourself. Replacing a listener's first edge is refused unless forced, since FCP cannot switch members over.",
  },
  none: {
    label: 'No Hosts',
    explain: 'No backend Host. Subscriptions are rewritten as they are served.',
  },
};

export function matchRuleWords(rule: ListenerMatchRule, remark: string | null): string {
  switch (rule.kind) {
    case 'remark':
      return `By remark: the entry with remark "${rule.remark || remark || ''}".`;
    case 'address':
      return 'By address: the entry that dials the node address and this port.';
    case 'whole-body':
      return 'Whole body: the subscription has only this entry.';
  }
}

export function originTransportWords(t: ListenerOriginTransport | null): string {
  if (!t) return 'Not declared. Fronts forward raw TCP to the port (L4 only).';
  if (t.scheme === 'http') return 'Plain HTTP behind the front. Only an L7 front can carry it.';
  const cert = t.certPublic
    ? `a publicly trusted certificate for ${t.certNames.join(', ') || 'no hostnames'}`
    : 'a certificate that is not publicly trusted';
  const host = t.acceptsHostHeader === 'any' ? 'any Host header' : 'only its own hostnames as Host';
  return `HTTPS with ${cert}. The node accepts ${host}.`;
}

// --- timeline links --------------------------------------------------------------------------------

export interface TimelineLinkParams {
  tab?: 'listeners';
  edge?: string;
  rotation?: string;
  listener?: string;
}
/** Which drawer (or tab) a timeline entry opens; null when it has nothing to open. */
export function timelineLinkParams(entry: {
  targetType: string | null;
  targetId: string | null;
  payload?: unknown;
}): TimelineLinkParams | null {
  const p =
    entry.payload && typeof entry.payload === 'object'
      ? (entry.payload as Record<string, unknown>)
      : {};
  const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
  if (entry.targetType === 'edge_rotation' && entry.targetId) return { rotation: entry.targetId };
  const rotationId = str(p.rotationId);
  if (rotationId) return { rotation: rotationId };
  if (entry.targetType === 'edge' && entry.targetId) return { edge: entry.targetId };
  const edgeId = str(p.edgeId);
  if (edgeId) return { edge: edgeId };
  if (entry.targetType === 'relay_listener') {
    const key = str(p.listenerKey);
    return key ? { tab: 'listeners', listener: key } : { tab: 'listeners' };
  }
  return null;
}
