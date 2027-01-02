/**
 * Keeps every language in step with the English text.
 *
 * `messages/translated.lock.json` records, per message, a short hash of the
 * English text and of each translation at the time they last matched. When the
 * English changes, its hash no longer fits and
 * `src/client/lib/i18n/translations.test.ts` fails until the translations are
 * updated and stamped:
 *
 *   bun run i18n:stamp
 *
 * Stamping refuses a message whose English changed while a translation did not.
 * When the change left the meaning alone (a typo), name the message:
 *
 *   bun run i18n:stamp --same-meaning home.title,faq.q1.answer
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

export const TRANSLATED_LOCALES = ['fa', 'ar', 'ru', 'zh'] as const;
export const LOCK_PATH = 'messages/translated.lock.json';

/** Message id → its text; a plural message is its variants as JSON. */
export type Catalog = Record<string, string>;
/** Message id → "<en> <fa> <ar> <ru> <zh>" hashes. */
export type Lock = Record<string, string>;

export function flattenCatalog(obj: Record<string, unknown>, prefix = ''): Catalog {
  const out: Catalog = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!prefix && k === '$schema') continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'string') out[key] = v;
    else if (Array.isArray(v)) out[key] = JSON.stringify(v);
    else if (v && typeof v === 'object')
      Object.assign(out, flattenCatalog(v as Record<string, unknown>, key));
  }
  return out;
}

export function readCatalog(locale: string): Catalog {
  return flattenCatalog(
    JSON.parse(readFileSync(`messages/${locale}.json`, 'utf8')) as Record<string, unknown>,
  );
}

const hash = (text: string) => createHash('sha256').update(text).digest('hex').slice(0, 10);

/** Messages whose English is not the English the translations were written for. */
export function outdated(en: Catalog, lock: Lock): string[] {
  return Object.keys(en).filter((k) => lock[k]?.split(' ')[0] !== hash(en[k]!));
}

/** The new lock, or the messages that still need a translation ("key (fa, zh)"). */
export function stamp(
  en: Catalog,
  translations: Record<string, Catalog>,
  lock: Lock,
  sameMeaning: ReadonlySet<string> = new Set(),
): { lock: Lock } | { refused: string[] } {
  const next: Lock = {};
  const refused: string[] = [];
  for (const key of Object.keys(en).sort()) {
    const was = lock[key]?.split(' ');
    const now = [en[key]!, ...TRANSLATED_LOCALES.map((l) => translations[l]?.[key] ?? '')].map(
      (text) => (text ? hash(text) : '-'),
    );
    const englishChanged = was !== undefined && was[0] !== now[0];
    const behind = TRANSLATED_LOCALES.filter((_, i) => {
      if (now[i + 1] === '-') return true;
      return englishChanged && !sameMeaning.has(key) && was[i + 1] === now[i + 1];
    });
    if (behind.length) refused.push(`${key} (${behind.join(', ')})`);
    next[key] = now.join(' ');
  }
  return refused.length ? { refused } : { lock: next };
}

export function readLock(): Lock {
  return JSON.parse(readFileSync(LOCK_PATH, 'utf8')) as Lock;
}

if (import.meta.main) {
  const flag = process.argv.indexOf('--same-meaning');
  const same = new Set(flag > 0 ? (process.argv[flag + 1] ?? '').split(',') : []);
  let lock: Lock = {};
  try {
    lock = readLock();
  } catch {
    // The first stamp.
  }
  const result = stamp(
    readCatalog('en'),
    Object.fromEntries(TRANSLATED_LOCALES.map((l) => [l, readCatalog(l)])),
    lock,
    same,
  );
  if ('refused' in result) {
    console.error(
      `Write these translations first (messages/<language>.json):\n  ${result.refused.join('\n  ')}\n` +
        'If the English changed but its meaning did not, pass --same-meaning <message>,<message>.',
    );
    process.exit(1);
  }
  writeFileSync(LOCK_PATH, JSON.stringify(result.lock, null, 2) + '\n');
  // eslint-disable-next-line no-console
  console.log(`stamped ${Object.keys(result.lock).length} messages`);
}
