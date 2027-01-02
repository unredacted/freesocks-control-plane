/**
 * A plan's name or description in the page's language. The built-in text is
 * translated; what an admin typed shows as typed, in every language.
 */
import { BUILT_IN_TIER_TEXT } from '../../shared/builtInTiers';
import { t, type MessageKey } from './i18n/index.svelte';

const KEYS = new Map<string, MessageKey>([
  [BUILT_IN_TIER_TEXT.freeName, 'tiers.builtIn.freeName'],
  [BUILT_IN_TIER_TEXT.freeBody, 'tiers.builtIn.freeBody'],
  [BUILT_IN_TIER_TEXT.memberName, 'tiers.builtIn.memberName'],
  [BUILT_IN_TIER_TEXT.memberBody, 'tiers.builtIn.memberBody'],
]);

export function tierText(stored: string): string {
  const key = KEYS.get(stored.trim());
  return key ? t(key) : stored;
}

/** The same text inside a paragraph: plan descriptions are stored without a full stop. */
export function tierSentence(stored: string): string {
  const text = tierText(stored).trim();
  if (/[.!?\u2026\u3002\uff01\uff1f\u061f]$/.test(text)) return text;
  return text + (/\p{sc=Han}$/u.test(text) ? '\u3002' : '.');
}
