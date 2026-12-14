import {
  attentionFactsLine,
  attentionSubject,
  attentionWho,
  type AttentionItem,
} from '../../edges/lib/attention';
import type { AttentionRow } from './words';
import { groupRows, splitLater, rowTitle, type OverviewRow } from '../overview/overviewModel';
import { alertFor, type Acknowledgments } from './acknowledgments.svelte';

export function edgeAlert(item: AttentionItem) {
  const title = rowTitle({ source: 'edge', key: item.id, severity: item.severity, item });
  const detail = [attentionSubject(item) || attentionWho(item), attentionFactsLine(item)]
    .filter(Boolean)
    .join(' · ');
  // Keep the occurrence, severity, targets and evidence, never the moving retry countdown.
  const facts = { ...item.facts };
  delete facts.nextTryInMs;
  delete facts.countedAt;
  return alertFor('edge', { ...item, facts }, title, detail);
}

export function overviewAlert(row: OverviewRow) {
  if (row.source === 'edge') return edgeAlert(row.item);
  // Chip labels depend on the number of visible backends. Relative ages change on each poll.
  return alertFor(
    row.source,
    [row.key, row.severity, row.condition ?? [row.text, row.detail, row.action]],
    row.title,
    [row.chip?.label, row.text].filter(Boolean).join(' · '),
  );
}

/** Filter members before grouping. A new subject of a reviewed kind is still outstanding. */
export function actionQueue(rows: readonly OverviewRow[], prefs: Acknowledgments) {
  const { now, later } = splitLater(rows);
  const acknowledged: OverviewRow[] = [];
  const pending = now.filter((row) => {
    if (!prefs.has(overviewAlert(row))) return true;
    acknowledged.push(row);
    return false;
  });
  return { groups: groupRows(pending), acknowledged, later };
}

// Only the action flag is personal. Keep every origin's actual dot and sentence.
export function acknowledgedOrigins(items: readonly AttentionItem[], prefs: Acknowledgments) {
  const acknowledged = new Map<string, Set<string>>();
  const pending = new Set<string>();
  for (const item of items) {
    const slug = item.relaySlug;
    if (!slug) continue;
    if (!prefs.has(edgeAlert(item))) pending.add(slug);
    else {
      const kinds = acknowledged.get(slug) ?? new Set<string>();
      kinds.add(item.kind);
      acknowledged.set(slug, kinds);
    }
  }
  for (const slug of pending) acknowledged.delete(slug);
  return acknowledged;
}

export function keyAlert(
  slug: string,
  issue: Pick<AttentionRow, 'key' | 'condition'>,
  detail: string,
) {
  return alertFor(
    'servers',
    [`${slug}:${issue.key}`, 'critical', issue.condition],
    'Key does not match',
    detail,
  );
}
