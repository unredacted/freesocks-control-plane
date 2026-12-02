/**
 * Drains in plain words for the node page (pure, unit-tested in drainWords.test.ts).
 *
 * An address that is "retiring" (edge publication `draining`) is no longer
 * given to anyone; members who still hold it keep it until their app
 * refreshes, and the reconcile cron (every 5 minutes) deletes it once its
 * drain has passed (`drainUntil`). A replace drains for `edge.drainMinutes`
 * (or the origin's own drain), a burn for `edge.burnedDrainMinutes`; a retired
 * server name stays accepted for `edge.sniDrainMinutes`.
 *
 * Exports:
 *   drainLength(minutes)              '24 h', '1 h 30 min', '45 min', '3 d'
 *   clockWords(at, now)               '08:30', '08:30 tomorrow', '08:30 on 19 Oct'
 *   retiringWords(edge, now)          the row's headline, its facts, and which actions it offers
 *   endNowWords(edge, address, now)   "Delete now" (or "Stop tracking") and its confirm
 *   replaceDrainMinutes(kind, ...)    how long a replaced address drains
 */
import { durationLabel } from '../lib/time';
import type { StatusFact, StatusWords } from './statusWords';

/** A drain length (minutes) in words: '24 h', '1 h 30 min', '45 min'; days past two. */
export function drainLength(minutes: number): string {
  const m = Math.max(0, Math.round(minutes));
  if (m < 60 || m > 2880) return durationLabel(m * 60_000);
  return m % 60 === 0 ? `${m / 60} h` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

const pad = (n: number) => String(n).padStart(2, '0');
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const dayKey = (d: Date) => `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;

/** A local clock time, with the day when it is not today: '08:30', '08:30 tomorrow', '08:30 on 19 Oct'. */
export function clockWords(at: Date, now: Date): string {
  const hm = `${pad(at.getHours())}:${pad(at.getMinutes())}`;
  if (dayKey(at) === dayKey(now)) return hm;
  const tomorrow = new Date(now);
  tomorrow.setDate(now.getDate() + 1);
  if (dayKey(at) === dayKey(tomorrow)) return `${hm} tomorrow`;
  return `${hm} on ${at.getDate()} ${MONTHS[at.getMonth()]}`;
}

export interface RetiringEdge {
  status: string;
  publication: string;
  drainUntil: string | null;
  managed: boolean;
  burnedAt: string | null;
  /**
   * A drained CDN front kept up for apps that have not refreshed (absent or
   * null: none): the latest it is deleted, and how many keys may still use it
   * at the last count (null: not counted yet).
   */
  drainHold?: { until: string; holders: number | null; countedAt: string | null } | null;
}

/**
 * A retiring address's status and the actions it offers. The status is a short
 * headline ("Retiring · replaced as blocked") and its facts, each on its own
 * line: why it is retiring, what happens to members, how many apps may still
 * use it (a CDN front kept up for them), and when it is deleted (how long from
 * now and the clock time). "Delete now" ends the drain early; "Keep as a
 * spare" stops it and makes the address a spare again, never for one replaced
 * as blocked (a burn). An address already being deleted offers neither.
 */
export function retiringWords(
  e: RetiringEdge,
  now: number = Date.now(),
): StatusWords & {
  word: string;
  /** What is left of the drain: '9 h 12 min (around 08:30 tomorrow)'; null when nothing is. */
  left: string | null;
  canDelete: boolean;
  canKeep: boolean;
  /** Kept up past its drain for apps that have not refreshed. */
  held: boolean;
} {
  const nowDate = new Date(now);
  if (e.status === 'destroying')
    return {
      word: 'Being deleted',
      headline: 'Being deleted',
      facts: e.managed
        ? [{ label: 'Deleted', text: 'FCP removes it at the provider now, then billing stops.' }]
        : [{ label: 'Tracking ends', text: "At FCP's next check." }],
      left: null,
      canDelete: false,
      canKeep: false,
      held: false,
    };
  const facts: StatusFact[] = [
    e.burnedAt
      ? { label: 'Why', text: 'Replaced as blocked, so it never comes back as a spare.' }
      : {
          label: 'Why',
          text: 'Taken out of use. Until it is deleted it can still be kept as a spare.',
        },
    {
      label: 'Members',
      text: 'No one new gets it. Members who have it are moved off it when their app next refreshes.',
    },
  ];
  const until = e.drainUntil ? Date.parse(e.drainUntil) : null;
  let left: string | null = null;
  const hold = e.managed && until !== null && until <= now ? (e.drainHold ?? null) : null;
  const atProvider: StatusFact = {
    label: 'At your provider',
    text: 'FCP did not create it, so delete it there.',
  };
  if (hold) {
    const holdUntil = Date.parse(hold.until);
    const latest = clockWords(new Date(holdUntil), nowDate);
    left = `until ${latest} at the latest`;
    facts.push(
      {
        label: 'Still used',
        text:
          hold.holders === null
            ? 'FCP is counting the apps that may still use it. It is kept up for them.'
            : `${hold.holders.toLocaleString('en-US')} ${hold.holders === 1 ? 'app' : 'apps'} may still use it, so it is kept up for them.`,
      },
      {
        label: 'Deleted',
        text:
          holdUntil > now
            ? `Once they have refreshed, or in ${durationLabel(holdUntil - now)} at the latest (${latest}). Then billing stops.`
            : "At FCP's next check (every 5 minutes), then billing stops.",
      },
    );
  } else if (until !== null && until <= now) {
    if (e.managed)
      facts.push({
        label: 'Deleted',
        text: "At FCP's next check (every 5 minutes), then billing stops.",
      });
    else
      facts.push(
        { label: 'Tracking ends', text: "At FCP's next check (every 5 minutes)." },
        atProvider,
      );
  } else if (until !== null) {
    left = `${durationLabel(until - now)} (around ${clockWords(new Date(until), nowDate)})`;
    if (e.managed) facts.push({ label: 'Deleted', text: `In ${left}, then billing stops.` });
    else facts.push({ label: 'Tracking ends', text: `In ${left}.` }, atProvider);
  }
  return {
    word: 'Retiring',
    headline: `Retiring · ${e.burnedAt ? 'replaced as blocked' : 'taken out of use'}`,
    facts,
    left,
    canDelete: true,
    canKeep: !e.burnedAt,
    held: hold !== null,
  };
}

/**
 * Ending a retiring address's drain now: its row action and confirm. FCP
 * deletes an address it created at the provider; one it only observes is
 * forgotten (no provider call), so that one says to delete it there.
 */
export function endNowWords(
  e: RetiringEdge,
  address: string,
  now: number = Date.now(),
): { label: string; title: string; body: string; done: string } {
  const r = retiringWords(e, now);
  const left = r.left;
  if (!e.managed)
    return {
      label: 'Stop tracking',
      title: `Stop tracking ${address} now?`,
      body:
        'FCP did not create this address, so it only stops tracking it. ' +
        'The address keeps working, and keeps billing, until you delete it at your provider. ' +
        'Members whose app has not refreshed keep using it until then.',
      done: `FCP no longer tracks ${address}. Delete it at your provider.`,
    };
  return {
    label: 'Delete now',
    title: `Delete ${address} now?`,
    body:
      'Members whose app has not refreshed since it was taken out of use lose it now. Their app reconnects once it refreshes.' +
      (r.held
        ? ` Left alone it stays up ${left}.`
        : left
          ? ` Left alone it would be deleted in ${left}.`
          : '') +
      ' FCP deletes it at the provider within 5 minutes, and billing stops.',
    done: `Deleting ${address}.`,
  };
}

/**
 * How long the address a replace takes out drains: the origin's drain
 * (`drainMinutes`, its own override or `edge.drainMinutes`), or for a burn the
 * fleet's `edge.burnedDrainMinutes`; null while the fleet setting is unknown.
 */
export function replaceDrainMinutes(
  kind: 'rotate' | 'burn',
  originDrainMinutes: number,
  burnedDrainMinutes: number | null,
): number | null {
  return kind === 'burn' ? burnedDrainMinutes : originDrainMinutes;
}
