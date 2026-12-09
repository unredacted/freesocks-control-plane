/**
 * The pure halves of the shared Servers building blocks in this folder, kept
 * apart from the .svelte files so they are unit-testable without a DOM.
 *
 * Exports:
 *   UiTone, PillKind, toneOfDot(dot), toneOfBadge(tone), worstTone(tones)
 *       the five status tones every part draws in (ok / warn / bad / info /
 *       muted), and how the older StatusDot colours and edgeCodes badge tones map
 *       onto them
 *   CheckState, BAR_COUNT, BAR_SPAN_MS, fitBars, bucketChecks, barsSummary, barTitle
 *       CheckBars: 48 half-hour bars, worst state per half hour, oldest first
 *   LoadLevel, loadLevel(fraction), LOAD_WORDS
 *       LoadMeter: three steps, the last one a warning
 *   ProblemSeverity, problemTone(severity), PROBLEM_GLYPH, problemAge(since, now)
 *       ProblemRow: the tile's tone and glyph, "for 41 min"
 *   FleetCounts, fleetWords(counts)
 *       FleetChip: "1 problem", "All working"
 *   StepState, StepDialogStep, stepStates(steps, current, done?)
 *       the rail of a StepDialog: done / current / upcoming per step
 *   advancedFoldLabel(label, changed), changedCount(values, defaults)
 *       "Advanced (2 changed)" and how many fields differ from their defaults
 */
import type { Tone } from '@client/lib/edgeCodes';
import type { Dot } from '../../edges/simple/runStages';
import { durationLabel } from '../../edges/lib/time';

/* ----------------------------------------------------------------- tones */

/** Healthy, a warning, a failure, news, and nothing to say. */
export type UiTone = 'ok' | 'warn' | 'bad' | 'info' | 'muted';
/** A StatusPill also has `busy`: work in progress, drawn in the info colour with a turning dot. */
export type PillKind = UiTone | 'busy';

const OF_DOT: Record<Dot, UiTone> = {
  green: 'ok',
  amber: 'warn',
  red: 'bad',
  blue: 'info',
  grey: 'muted',
};

/** The tone of a StatusDot colour (the status words of runStages / statusWords). */
export const toneOfDot = (dot: Dot): UiTone => OF_DOT[dot];

const OF_BADGE: Record<Tone, UiTone> = {
  success: 'ok',
  warning: 'warn',
  danger: 'bad',
  info: 'info',
  neutral: 'muted',
  muted: 'muted',
};

/** The tone of an edgeCodes badge `Tone`. */
export const toneOfBadge = (tone: Tone): UiTone => OF_BADGE[tone];

const RANK: Record<UiTone, number> = { bad: 4, warn: 3, info: 2, ok: 1, muted: 0 };

/** The worst of several tones (bad > warn > info > ok > muted); muted for none. */
export function worstTone(tones: Iterable<UiTone>): UiTone {
  let worst: UiTone = 'muted';
  for (const t of tones) if (RANK[t] > RANK[worst]) worst = t;
  return worst;
}

/* ------------------------------------------------------------ check bars */

/** One half hour of checks: all passed, some failed, all failed, or no check ran. */
export type CheckState = 'ok' | 'warn' | 'bad' | 'none';
/** 24 hours of half hours. */
export const BAR_COUNT = 48;
export const BAR_SPAN_MS = 30 * 60_000;

const CHECK_RANK: Record<CheckState, number> = { none: 0, ok: 1, warn: 2, bad: 3 };

/**
 * Exactly `count` bars, oldest first: the newest `count` of `states`, padded
 * at the OLD end with `none` when there are fewer (a node added an hour ago
 * shows 46 empty bars, then two real ones at the right).
 */
export function fitBars(states: readonly CheckState[], count = BAR_COUNT): CheckState[] {
  if (states.length >= count) return states.slice(states.length - count);
  return [...Array<CheckState>(count - states.length).fill('none'), ...states];
}

/**
 * Raw check results into `count` buckets of `spanMs` ending at `now`, oldest
 * first. A bucket takes its WORST result (one blocked run in a half hour
 * makes it red); a bucket with no run is `none`. Results outside the window,
 * or with a time that is not a number, are left out.
 */
export function bucketChecks(
  points: ReadonlyArray<{ at: number; state: CheckState }>,
  now: number,
  count = BAR_COUNT,
  spanMs = BAR_SPAN_MS,
): CheckState[] {
  const out = Array<CheckState>(count).fill('none');
  const start = now - count * spanMs;
  for (const p of points) {
    if (!Number.isFinite(p.at) || p.at <= start || p.at > now) continue;
    // A result exactly at a boundary belongs to the half hour it ends.
    const i = Math.min(count - 1, Math.ceil((p.at - start) / spanMs) - 1);
    if (CHECK_RANK[p.state] > CHECK_RANK[out[i]!]) out[i] = p.state;
  }
  return out;
}

const CHECK_WORD: Record<CheckState, string> = {
  ok: 'passed',
  warn: 'failed on some networks',
  bad: 'failed',
  none: 'not checked',
};

/** The bars as one sentence for a screen reader: "Last 24 hours: 40 passed, 3 failed on some networks, 5 failed." */
export function barsSummary(states: readonly CheckState[], span = 'Last 24 hours'): string {
  const n: Record<CheckState, number> = { ok: 0, warn: 0, bad: 0, none: 0 };
  for (const s of states) n[s]++;
  if (n.none === states.length) return `${span}: no checks yet.`;
  const parts = (['ok', 'warn', 'bad', 'none'] as const)
    .filter((s) => n[s] > 0)
    .map((s) => `${n[s]} ${CHECK_WORD[s]}`);
  return `${span}: ${parts.join(', ')}.`;
}

/** A bar's hover text: its age ("2 h ago") and its state. Index 0 is the oldest. */
export function barTitle(index: number, count: number, state: CheckState, spanMs = BAR_SPAN_MS) {
  const ageMs = (count - 1 - index) * spanMs;
  const latest = spanMs >= 60 * 60_000 ? 'Last hour' : 'Last half hour';
  const when = ageMs === 0 ? latest : `${durationLabel(ageMs)} ago`;
  return `${when}: ${CHECK_WORD[state]}`;
}

/* ------------------------------------------------------------ load meter */

/** 0: no reading; 1 low, 2 medium, 3 high (drawn as a warning). */
export type LoadLevel = 0 | 1 | 2 | 3;
export const LOAD_WORDS: Record<LoadLevel, string> = {
  0: 'Load not known',
  1: 'Load low',
  2: 'Load medium',
  3: 'Load high',
};

/** A load share (0 to 1, CPU or connections against capacity) as a meter level. */
export function loadLevel(fraction: number | null | undefined): LoadLevel {
  if (fraction === null || fraction === undefined || !Number.isFinite(fraction)) return 0;
  if (fraction >= 0.75) return 3;
  if (fraction >= 0.4) return 2;
  return 1;
}

/* ----------------------------------------------------------- problem rows */

/** The severities of the Action needed lists (IssueRow's own words), plus `ok` for a solved row. */
export type ProblemSeverity = 'critical' | 'warning' | 'info' | 'ok';

const PROBLEM_TONE: Record<ProblemSeverity, UiTone> = {
  critical: 'bad',
  warning: 'warn',
  info: 'info',
  ok: 'ok',
};
export const problemTone = (s: ProblemSeverity): UiTone => PROBLEM_TONE[s];

/** The tile's glyph per severity: a shape as well as a colour. */
export const PROBLEM_GLYPH: Record<ProblemSeverity, string> = {
  critical: '!',
  warning: '▲',
  info: 'i',
  ok: '✓',
};

/** How long a problem has lasted: "for 41 min", "for 2 h 10 min"; '' when not known or in the future. */
export function problemAge(since: string | number | null | undefined, now = Date.now()): string {
  if (since === null || since === undefined || since === '') return '';
  const t = typeof since === 'number' ? since : new Date(since).getTime();
  if (!Number.isFinite(t) || t > now) return '';
  if (now - t < 60_000) return 'just now';
  return `for ${durationLabel(now - t)}`;
}

/* ------------------------------------------------------------- fleet chip */

export interface FleetCounts {
  ok: number;
  warn: number;
  bad: number;
  /** Nodes whose state is not known yet (just added, not checked). */
  unknown?: number;
}

/**
 * The fleet chip's words and tone: problems first ("2 problems" counts warn +
 * bad), else "All working", else "Not checked yet" (or "No nodes").
 */
export function fleetWords(c: FleetCounts): { label: string; tone: UiTone } {
  const problems = c.warn + c.bad;
  if (problems > 0) {
    return {
      label: problems === 1 ? '1 problem' : `${problems} problems`,
      tone: c.bad > 0 ? 'bad' : 'warn',
    };
  }
  if (c.ok > 0) return { label: 'All working', tone: 'ok' };
  if ((c.unknown ?? 0) > 0) return { label: 'Not checked yet', tone: 'muted' };
  return { label: 'No nodes', tone: 'muted' };
}

/* ------------------------------------------------------------ step dialog */

export type StepState = 'done' | 'current' | 'upcoming';

export interface StepDialogStep {
  id: string;
  title: string;
  /** A short word under an upcoming step, like "optional". */
  note?: string;
  /** What was chosen in this step, one line under it once it is done ("Maximum privacy · eu-1"). */
  summary?: string;
}

/**
 * Each step's state on the rail: the current one, the ones before it done,
 * the ones after it upcoming. `done` marks steps done out of order (a step
 * after the current one that already finished stays done when going back).
 */
export function stepStates(
  steps: readonly StepDialogStep[],
  current: string,
  done: readonly string[] = [],
): Record<string, StepState> {
  const at = steps.findIndex((s) => s.id === current);
  const finished = new Set(done);
  const out: Record<string, StepState> = {};
  steps.forEach((s, i) => {
    out[s.id] = s.id === current ? 'current' : i < at || finished.has(s.id) ? 'done' : 'upcoming';
  });
  return out;
}

/* ---------------------------------------------------------- advanced fold */

/** "Advanced", or "Advanced (2 changed)" once a field under it differs from its default. */
export const advancedFoldLabel = (label: string, changed: number): string =>
  changed > 0 ? `${label} (${changed} changed)` : label;

/**
 * How many of `values` differ from `defaults` (by key, compared as JSON so
 * arrays and objects count by content). A key with no default counts when it
 * is set to anything but empty.
 */
export function changedCount(
  values: Readonly<Record<string, unknown>>,
  defaults: Readonly<Record<string, unknown>>,
): number {
  const empty = (v: unknown) => v === undefined || v === null || v === '';
  let n = 0;
  for (const [k, v] of Object.entries(values)) {
    if (!Object.hasOwn(defaults, k)) {
      if (!empty(v)) n++;
      continue;
    }
    const d = defaults[k];
    if (empty(v) && empty(d)) continue;
    if (JSON.stringify(v) !== JSON.stringify(d)) n++;
  }
  return n;
}
