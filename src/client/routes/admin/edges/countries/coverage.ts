import type { CountryViewCoverage, ProbeSourceHealth } from '@shared/contracts/edges';
import { relativeTime } from '../lib/time';

/** Freshness is decided by the server. Never infer a block from source health. */
export function checkCoverage(
  probes: CountryViewCoverage,
  health: readonly ProbeSourceHealth[],
  enabled: boolean,
  now: number,
) {
  const recent = probes.sources.filter((s) => s.fresh);
  const last = Math.max(0, ...probes.sources.map((s) => s.lastAt ?? 0));
  const age = last ? `Last answer ${relativeTime(last, now)}` : 'No answers yet';
  const failing = probes.sources.filter((s) =>
    health.some((h) => h.source === s.source && h.failing),
  );
  let label: string;
  if (!enabled) label = 'Scheduled checks off';
  else if (!probes.asked) label = 'Checks off here';
  else if (!probes.sources.length) label = 'No source enabled';
  else if (failing.length === probes.sources.length) label = 'Sources unavailable';
  else if (!recent.length) label = last ? 'No recent answers' : 'Waiting for evidence';
  else
    label = `${recent.length} of ${probes.sources.length} ${probes.sources.length === 1 ? 'source' : 'sources'} current`;
  return { label, age };
}
