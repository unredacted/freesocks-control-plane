/**
 * Words and small pure helpers for an account's hostname pool (a provider with
 * no API to add a hostname: the operator adds names at the provider and lists
 * them here; HostnamePoolCard.svelte).
 *
 * Exports:
 *   POOL_STATE_WORDS                 state -> { label, kind (pill), hint }
 *   poolSummary(pool)                "2 of 5 left"
 *   parsePoolText(text)              the textarea's names, cleaned, in order, once each
 *   poolTextOf(pool)                 the list as the textarea shows it (one a line)
 *   poolTextProblem(text)            why the text cannot be saved, or null
 */
import type { EdgeProviderAccountAdmin } from '../../../../../shared/contracts/edges';

type Pool = NonNullable<EdgeProviderAccountAdmin['hostnamePool']>;
type PoolState = Pool[number]['state'];

export const POOL_STATE_WORDS: Record<
  PoolState,
  { label: string; kind: 'ok' | 'muted' | 'warn'; hint: string }
> = {
  free: { label: 'Free', kind: 'ok', hint: 'A new front can take it.' },
  taken: {
    label: 'Taken',
    kind: 'muted',
    hint: 'A front took it. A name is handed out once, so a blocked name never comes back.',
  },
  other_zone: {
    label: 'No zone',
    kind: 'warn',
    hint: "It is not directly under a zone of this account's locations, so no front can take it.",
  },
};

export function poolSummary(pool: Pool): string {
  const free = pool.filter((p) => p.state === 'free').length;
  if (pool.length === 0) return 'No hostname listed';
  return `${free} of ${pool.length} left`;
}

const HOSTNAME = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-)){2,}$/;

export function parsePoolText(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const h = raw.trim().toLowerCase().replace(/\.$/, '');
    if (h && !out.includes(h)) out.push(h);
  }
  return out;
}

export const poolTextOf = (pool: Pool): string => pool.map((p) => p.hostname).join('\n');

export function poolTextProblem(text: string): string | null {
  const bad = parsePoolText(text).filter((h) => h.length > 253 || !HOSTNAME.test(h));
  if (bad.length === 0) return null;
  return `Not a hostname like name.example.org: ${bad.slice(0, 3).join(', ')}`;
}
