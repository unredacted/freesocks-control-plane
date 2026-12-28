/**
 * The words of one Activity event's details (ActivityEventSheet.svelte), pure
 * and unit-tested. The server sends the row, its run, the addresses and the
 * transport it names and who started it (`TimelineEventDetail`); these turn
 * that into lines a person reads. No em-dashes, no API paths.
 *
 * Exports:
 *   startedByWords(entry, actor)     who or what did it ("Automatic replacement", "An admin (Op)")
 *   outcomeOf(entry, rotation)       { tone, words }: how it ended, or null for a plain record
 *   EDGE_ROLE_WORDS                  an address's part in the event
 *   recordedRows(payload)            the payload's other facts as label / value rows
 *   relatedHeading(relatedBy)        the heading over the related events
 *   probeTargetOf(entry)             the probe target a probe row is about, or null
 *   setupRunOf(entry)                the guided setup run a row names, or null
 *   DetailsLink                      a link into the node's details (tab + drawer)
 */
import type { TimelineEventDetail } from '../../../../../shared/contracts/edges';
import { codeLabel, phaseLabel, providerAnswerWords } from '@client/lib/edgeCodes';
import { countryName } from '@client/lib/countries';
import { durationLabel } from './time';
import type { RelayTab } from './routes';
import type { KeyValueRow } from './types';

/** Where an address, run or transport link in the details goes: a tab of the node's details. */
export interface DetailsLink {
  tab: RelayTab;
  edge?: string | null;
  rotation?: string | null;
  listener?: string | null;
}

type Entry = Pick<
  TimelineEventDetail['entry'],
  'action' | 'actorType' | 'payload' | 'targetType' | 'targetId'
>;
type Actor = TimelineEventDetail['actor'];
type Rotation = TimelineEventDetail['rotation'];

const record = (payload: unknown): Record<string, unknown> =>
  payload && typeof payload === 'object' && !Array.isArray(payload)
    ? (payload as Record<string, unknown>)
    : {};
const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);

/**
 * Who or what did it. An admin's row names the admin; FCP's own row says which
 * of its jobs: automatic replacement (the block detector), upkeep (the
 * reconcile job), an API token, or a scheduled job when it names none.
 */
export function startedByWords(entry: Pick<Entry, 'actorType'>, actor: Actor): string {
  const admin = actor.adminName ? ` (${actor.adminName})` : '';
  if (entry.actorType === 'admin') return `An admin${admin}`;
  if (entry.actorType === 'webhook') return 'A webhook';
  if (entry.actorType === 'member') return 'A member';
  if (entry.actorType === 'anonymous') return 'Someone not signed in';
  switch (actor.trigger) {
    case 'detector':
      return 'Automatic replacement (the block detector)';
    case 'reconcile':
      return 'FCP upkeep (the reconcile job)';
    case 'api':
      return 'An API token or automation';
    case 'manual':
      return `FCP, for a run an admin started${admin}`;
    default:
      return 'FCP, on its own schedule';
  }
}

export type OutcomeTone = 'success' | 'warning' | 'danger' | 'muted';

const FAILED = new Set([
  'edge.rotation_failed',
  'edge.destroy_failed',
  'edge.quarantined',
  'edge.fresh_name_blocked',
  'edge.transport_blocked',
  'edge.cdn_refused',
]);
const HELD = new Set(['edge.publish_held', 'edge.auto_replace_held']);
/**
 * Things FCP saw rather than did: nothing was tried, so nothing failed or was
 * held. They get words of their own.
 */
const OBSERVED: Record<string, string> = {
  'edge.block_suspected': 'Signs of a block were seen.',
  'edge.drift': 'What the backend serves did not match what FCP expects.',
};
const DONE = new Set([
  'edge.rotated',
  'edge.published',
  'edge.verified',
  'edge.destroyed',
  'edge.quarantine_resolved',
  'edge.block_cleared',
  'edge.rolled_back',
]);

/**
 * How it ended, in one line. A failure or a hold says why (its code in words,
 * then the provider's own answer); a run's row adds where the run stands.
 * Null for a plain record (a setting changed, a row added).
 */
export function outcomeOf(
  entry: Pick<Entry, 'action' | 'payload'>,
  rotation: Rotation,
): { tone: OutcomeTone; words: string } | null {
  const p = record(entry.payload);
  const code = str(p.code) ?? str(p.outcome) ?? str(p.reason);
  const why = [code ? codeLabel(code.replace(/^edge\./, '')) : null, providerAnswerWords(p)]
    .filter(Boolean)
    .join('. ');
  const seen = OBSERVED[entry.action];
  if (seen) return { tone: 'warning', words: seen };
  if (FAILED.has(entry.action)) return { tone: 'danger', words: why || 'It did not go through.' };
  if (HELD.has(entry.action)) return { tone: 'warning', words: why || 'It was held back.' };
  if (p.verdict === 'blocked') return { tone: 'danger', words: 'Blocked' };
  if (DONE.has(entry.action)) return { tone: 'success', words: why || 'Done.' };
  if (rotation) {
    const phase = phaseLabel(rotation.phase);
    if (!rotation.terminal) return { tone: 'muted', words: `Its run is still going: ${phase}.` };
    const tone: OutcomeTone =
      rotation.phase === 'done' ? 'success' : rotation.phase === 'failed' ? 'danger' : 'warning';
    return { tone, words: `Its run ended: ${phase}.` };
  }
  return why ? { tone: 'muted', words: why } : null;
}

export const EDGE_ROLE_WORDS: Record<TimelineEventDetail['edges'][number]['role'], string> = {
  subject: 'Address',
  from: 'Replaced address',
  to: 'New address',
};

/** Keys the sheet already shows as links or in its header. */
const SHOWN_ELSEWHERE = new Set([
  'relaySlug',
  'slug',
  'edgeId',
  'fromEdgeId',
  'toEdgeId',
  'rotationId',
  'listenerKey',
  'trigger',
  'answer',
  'runId',
  'targetKey',
]);
const CODE_KEYS = new Set([
  'code',
  'reason',
  'outcome',
  'phase',
  'step',
  'veto',
  'why',
  'kind',
  'verdict',
]);
const COUNTRY_KEYS = new Set(['country', 'topCountry', 'countries']);
const KEY_WORDS: Record<string, string> = {
  hostsFlipped: 'Hosts re-pointed',
  hosts: 'Hosts',
  remarks: 'Host entries',
  poolIndex: 'Pool place',
  epoch: 'Pool version',
  durationMs: 'Took',
  fromProvider: 'From provider',
  toProvider: 'To provider',
  changedKeys: 'Changed',
  ipVersion: 'IP version',
  burn: 'Burned',
};

/** "hostsFlipped" -> "Hosts flipped" (a key with no words of its own). */
export function keyWords(key: string): string {
  if (KEY_WORDS[key]) return KEY_WORDS[key];
  const spaced = key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_.]+/g, ' ')
    .toLowerCase();
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function valueWords(key: string, v: unknown): string | null {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'boolean') return v ? 'Yes' : 'No';
  if (key === 'durationMs' && typeof v === 'number') return durationLabel(v);
  // Pool places count from one in words (the stored index counts from zero).
  if (key === 'poolIndex' && typeof v === 'number') return String(v + 1);
  if (typeof v === 'number') return String(v);
  if (typeof v === 'string') {
    if (COUNTRY_KEYS.has(key) && /^[A-Z]{2}$/.test(v)) return countryName(v, 'en');
    return CODE_KEYS.has(key) ? codeLabel(v.replace(/^edge\./, '')) : v;
  }
  if (Array.isArray(v)) {
    const parts = v.map((x) => valueWords(key, x)).filter((x): x is string => !!x);
    return parts.length > 0 ? parts.join(', ') : null;
  }
  if (typeof v === 'object') {
    const parts = Object.entries(v as Record<string, unknown>)
      .map(([k, x]) => {
        const w = valueWords(k, x);
        return w ? `${keyWords(k)}: ${w}` : null;
      })
      .filter((x): x is string => !!x);
    return parts.length > 0 ? parts.join('; ') : null;
  }
  return null;
}

/**
 * Every other fact the row recorded, as label / value rows. The payload was
 * cut to the action's audit allowlist when it was written, so it holds no
 * secret; ids the sheet links to are left out here.
 */
export function recordedRows(payload: unknown): KeyValueRow[] {
  const out: KeyValueRow[] = [];
  for (const [k, v] of Object.entries(record(payload))) {
    if (SHOWN_ELSEWHERE.has(k)) continue;
    const value = valueWords(k, v);
    if (value) out.push({ label: keyWords(k), value });
  }
  return out;
}

export function relatedHeading(relatedBy: TimelineEventDetail['relatedBy']): string {
  return relatedBy === 'rotation' ? 'Other steps of this run' : 'Recent events for this address';
}

/** The probe target a probe row is about (`edge:<id>` and the like), or null. */
export function probeTargetOf(entry: Entry): string | null {
  if (entry.targetType === 'probe_target' && entry.targetId) return entry.targetId;
  return str(record(entry.payload).targetKey);
}

/** The guided setup run a row names (`edge.setup_run.*`), or null. */
export function setupRunOf(entry: Pick<Entry, 'payload'>): string | null {
  return str(record(entry.payload).runId);
}
