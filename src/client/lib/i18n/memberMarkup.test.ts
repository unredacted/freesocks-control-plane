// @vitest-environment node
/**
 * Member pages take every word from the message files: text typed straight into
 * a component would stay English in every language. The admin console is
 * English only, so it is left out.
 */
import { globSync, readFileSync } from 'node:fs';
import { parse } from 'svelte/compiler';
import { expect, test } from 'vitest';

const FILES = globSync('src/client/**/*.svelte').filter(
  (f) =>
    !/\/(admin|testing)\//.test(f) &&
    !f.includes('components/ui/') &&
    // The unsaved-changes guard is used by the admin console only.
    !f.endsWith('DirtyNavigationGuard.svelte'),
);

/** Names that read the same in every language. */
const NAMES = new Set(['FreeSocks', 'Unredacted', 'HPKE', 'QR', 'Telegram', 'GitHub', 'GB']);
const SPOKEN_ATTRIBUTES = new Set(['aria-label', 'placeholder', 'title', 'alt', 'label']);

/** Entities, web addresses and network numbers aren't words. */
const words = (text: string) =>
  (text.replace(/&[a-z]+;|\w+(\.\w+)+|AS\d+/g, ' ').match(/[A-Za-z]{2,}/g) ?? []).filter(
    (w) => !NAMES.has(w),
  );

interface Node {
  type?: string;
  name?: string;
  data?: string;
  value?: unknown;
  [k: string]: unknown;
}

function typedIn(source: string): string[] {
  const found: string[] = [];
  const visit = (node: unknown): void => {
    if (Array.isArray(node)) return node.forEach(visit);
    if (!node || typeof node !== 'object') return;
    const n = node as Node;
    if (n.type === 'Attribute') {
      if (SPOKEN_ATTRIBUTES.has(n.name ?? '') && Array.isArray(n.value))
        for (const part of n.value as Node[])
          if (part.type === 'Text' && words(part.data ?? '').length)
            found.push(`${n.name}="${part.data}"`);
      if (!Array.isArray(n.value)) visit(n.value);
      return;
    }
    if (n.type === 'Text' && words(n.data ?? '').length) found.push((n.data ?? '').trim());
    for (const [k, v] of Object.entries(n)) if (k !== 'parent') visit(v);
  };
  visit(parse(source, { modern: true }).fragment);
  for (const [, text] of source.matchAll(/toast\.\w+\(\s*['"`]([^'"`]+)/g)) found.push(text!);
  return found;
}

/** A plan's stored name or description shown without `lib/tierCopy.ts` stays English. */
function untranslatedPlanText(source: string): string[] {
  const found: string[] = [];
  const visit = (node: unknown): void => {
    if (Array.isArray(node)) return node.forEach(visit);
    if (!node || typeof node !== 'object') return;
    const n = node as Node & { start: number; end: number };
    if (n.type === 'ExpressionTag') {
      const shown = source.slice(n.start, n.end);
      if (
        /tier\??\.(name|description)\b|\btierName\b/i.test(shown) &&
        !/\btier(Text|Sentence)\(/.test(shown)
      )
        found.push(shown);
      return;
    }
    for (const [k, v] of Object.entries(n)) if (k !== 'parent') visit(v);
  };
  visit(parse(source, { modern: true }).fragment);
  return found;
}

test('the scan sees text typed into a component', () => {
  expect(typedIn('<p>Hello there</p>')).toEqual(['Hello there']);
  expect(typedIn('<input placeholder="Search coins" class="mt-2" />')).toHaveLength(1);
  expect(typedIn("<script>toast.error('It failed')</script>")).toEqual(['It failed']);
  expect(typedIn('<p class="mt-2">{t(\'home.title\')} FreeSocks</p>')).toEqual([]);
});

test('no member page has words typed into it', () => {
  expect(FILES.length).toBeGreaterThan(50);
  const found = FILES.flatMap((f) => typedIn(readFileSync(f, 'utf8')).map((w) => `${f}: ${w}`));
  expect(found, 'move these to messages/*.json').toEqual([]);
});

test('every plan name and description a member sees is translated', () => {
  expect(untranslatedPlanText("<p>{memberTier?.description ?? t('x')}</p>")).toHaveLength(1);
  expect(untranslatedPlanText('<p>{tierText(tier.name)}</p>')).toEqual([]);
  const found = FILES.flatMap((f) =>
    untranslatedPlanText(readFileSync(f, 'utf8')).map((w) => `${f}: ${w}`),
  );
  expect(found, 'show it through tierText() or tierSentence()').toEqual([]);
});
