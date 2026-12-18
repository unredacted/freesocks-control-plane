/**
 * Built-in copy for the SHIPPED connection modes, keyed by FAMILY id and by
 * LEAF id, plus the resolution helpers every mode surface renders through.
 * Shared by DeliveryPreference (the picker) and ConnectionModeSwitcher (the
 * confirm dialog + toasts) so the two can never drift.
 *
 * Resolution order everywhere: an admin-set catalog label/description
 * (verbatim, all locales) → the built-in i18n key below → a HUMANIZED slug as
 * the last resort (raw ids must never render; the CMS requires a label on
 * admin-created ids, so the humanizer only covers deploy skew and legacy
 * rows). Icons live in connectionModeIcons.ts (an open iconId registry,
 * .svelte-bearing — deliberately NOT imported here so this module stays
 * loadable in pure-TS tests) and ride the wire per family.
 */
import { t, tEn, type MessageKey } from './i18n/index.svelte';
import { humanizeSlug } from './humanize';

export { humanizeSlug } from './humanize';

export interface FamilyCopy {
  titleKey: MessageKey;
  bodyKey: MessageKey;
  /** The who-is-this-for chip. Named separately from the body because an admin
   *  label/description override replaces the copy but not the audience. */
  audienceKey: MessageKey;
}

export const FAMILY_COPY: Record<string, FamilyCopy> = {
  freedom: {
    titleKey: 'delivery.freedomTitle',
    bodyKey: 'delivery.freedomBody',
    audienceKey: 'delivery.freedomAudience',
  },
  privacy: {
    titleKey: 'delivery.privacyTitle',
    bodyKey: 'delivery.privacyBody',
    audienceKey: 'delivery.privacyAudience',
  },
};

/** `bodyKey` describes the mode as it ships; `rawConfigBodyKey`, when set, is
 *  the body for a deployment that delivers it as a hand-copied configuration
 *  instead (the copy follows the mode's `deliveryStyle`, never a guess). */
export const MODE_COPY: Record<
  string,
  { titleKey: MessageKey; bodyKey: MessageKey; rawConfigBodyKey?: MessageKey }
> = {
  // Automatic: every Freedom mode's entries in one subscription.
  'freedom-auto': { titleKey: 'delivery.freedomAutoTitle', bodyKey: 'delivery.freedomAutoBody' },
  'freedom-ws': { titleKey: 'delivery.freedomWsTitle', bodyKey: 'delivery.freedomWsBody' },
  'freedom-reality': {
    titleKey: 'delivery.freedomRealityTitle',
    bodyKey: 'delivery.freedomRealityLinkBody',
    rawConfigBodyKey: 'delivery.freedomRealityBody',
  },
  // XHTTP under REALITY: its own mode, never the only entry of a REALITY body,
  // because sing-box has no XHTTP and the panel leaves it out of sing-box bodies
  // (the body names the apps that carry it).
  'freedom-xhttp': { titleKey: 'delivery.freedomXhttpTitle', bodyKey: 'delivery.freedomXhttpBody' },
  'privacy-reality': {
    titleKey: 'delivery.privacyRealityTitle',
    bodyKey: 'delivery.privacyRealityBody',
  },
  // Hysteria 2 over UDP, with the node's REALITY entry as its backup.
  'privacy-hysteria': {
    titleKey: 'delivery.privacyHysteriaTitle',
    bodyKey: 'delivery.privacyHysteriaBody',
  },
};

interface FamilyLike {
  id: string;
  label?: string | null;
  description?: string | null;
  audience?: string | null;
}
interface ModeLike {
  id: string;
  family?: string | null;
  label?: string | null;
  description?: string | null;
  deliveryStyle?: 'url' | 'rawConfig';
}

export function familyTitle(f: FamilyLike): string {
  if (f.label?.trim()) return f.label;
  return FAMILY_COPY[f.id] ? t(FAMILY_COPY[f.id]!.titleKey) : humanizeSlug(f.id);
}
export function familyBody(f: FamilyLike): string {
  if (f.description?.trim()) return f.description;
  return FAMILY_COPY[f.id] ? t(FAMILY_COPY[f.id]!.bodyKey) : '';
}
/** The audience chip: admin-set text → built-in i18n → none (''). A DB-created
 *  family gets a chip exactly when the admin typed one. */
export function familyAudience(f: FamilyLike): string {
  if (f.audience?.trim()) return f.audience;
  return FAMILY_COPY[f.id] ? t(FAMILY_COPY[f.id]!.audienceKey) : '';
}
export function modeTitle(m: ModeLike): string {
  if (m.label?.trim()) return m.label;
  return MODE_COPY[m.id] ? t(MODE_COPY[m.id]!.titleKey) : humanizeSlug(m.id);
}
export function modeBody(m: ModeLike): string {
  if (m.description?.trim()) return m.description;
  const copy = MODE_COPY[m.id];
  if (!copy) return '';
  return t(
    m.deliveryStyle === 'rawConfig' && copy.rawConfigBodyKey ? copy.rawConfigBodyKey : copy.bodyKey,
  );
}

/** The admin CMS names (English-only): the admin-set label, else the built-in
 *  English name, else the humanized slug. Never a placeholder. */
export function adminFamilyName(f: FamilyLike): string {
  if (f.label?.trim()) return f.label;
  return FAMILY_COPY[f.id] ? tEn(FAMILY_COPY[f.id]!.titleKey) : humanizeSlug(f.id);
}
export function adminModeName(m: ModeLike): string {
  if (m.label?.trim()) return m.label;
  return MODE_COPY[m.id] ? tEn(MODE_COPY[m.id]!.titleKey) : humanizeSlug(m.id);
}

/**
 * The admin name of a mode shown OUTSIDE its family's section (a picker or a
 * list mixing families): "Freedom · REALITY", never a bare "REALITY", since two
 * families can each have a REALITY mode. A name that already starts with the
 * family's is kept as it is.
 */
export function adminModeFullName(m: ModeLike, families: readonly FamilyLike[]): string {
  const leaf = adminModeName(m);
  if (!m.family) return leaf;
  const f = families.find((x) => x.id === m.family);
  const parent = f
    ? adminFamilyName(f)
    : FAMILY_COPY[m.family]
      ? tEn(FAMILY_COPY[m.family]!.titleKey)
      : humanizeSlug(m.family);
  return leaf.toLowerCase().startsWith(parent.toLowerCase()) ? leaf : `${parent} · ${leaf}`;
}

/**
 * The name to show when a mode is referenced OUTSIDE the picker (confirm dialog,
 * toasts, audit-facing copy). Qualified with its family so "REALITY" alone is
 * never ambiguous — two families can each have a REALITY transport.
 */
export function qualifiedModeLabel(m: ModeLike, families: FamilyLike[]): string {
  const leaf = modeTitle(m);
  const family = m.family ? families.find((f) => f.id === m.family) : undefined;
  if (!family) return leaf;
  const parent = familyTitle(family);
  return parent && parent !== leaf ? `${parent} - ${leaf}` : leaf;
}

/**
 * The member-facing names of some modes, in order, as one list ("WebSocket,
 * REALITY"): an Automatic mode's methods, or the ones off right now. A mode
 * the catalog no longer lists goes by its built-in name, else its slug.
 */
export function modeNames(ids: readonly string[], modes: readonly ModeLike[]): string {
  return ids.map((id) => modeTitle(modes.find((m) => m.id === id) ?? { id })).join(', ');
}
