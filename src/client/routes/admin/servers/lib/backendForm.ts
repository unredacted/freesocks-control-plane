/**
 * The backend connection form's logic (pure; unit-tested in
 * backendForm.test.ts), shared by the editor under Settings -> Backends
 * (`../../BackendServerEditor.svelte`) and Add a backend on Nodes
 * (`../components/AddBackendDialog.svelte`): the test-connection body, the
 * create/edit payload, a slug from a name, and which advanced fields differ
 * from a new backend's defaults.
 *
 * Secrets (the Remnawave API token, the Outline API URL) are only sent when
 * typed: on an edit a blank one keeps what the server holds.
 */
import { z } from 'zod';
import type { BackendId } from '../../../../../shared/contracts/backends';

export interface BackendFormValues {
  backend: BackendId;
  name: string;
  slug: string;
  location: string;
  locationLabel: string;
  /** Free text so it can be blank (no map dot); parsed on save. */
  locationLat: string;
  locationLng: string;
  isActive: boolean;
  priority: number;
  /** Free text so it can be blank (no cap); parsed on save. */
  maxKeys: string;
  /** Empty = every tier. */
  allowedTierIds: string[];
  baseUrl: string;
  apiToken: string;
  apiUrl: string;
  websocketEnabled: boolean;
  websocketDomain: string;
  prometheusUrl: string;
}

/** A new backend before anything is typed. */
export const NEW_BACKEND: BackendFormValues = {
  backend: 'remnawave',
  name: '',
  slug: '',
  location: '',
  locationLabel: '',
  locationLat: '',
  locationLng: '',
  isActive: true,
  priority: 0,
  maxKeys: '',
  allowedTierIds: [],
  baseUrl: '',
  apiToken: '',
  apiUrl: '',
  websocketEnabled: false,
  websocketDomain: '',
  prometheusUrl: '',
};

/** The fields Add a backend keeps under Advanced. */
export const ADVANCED_FIELDS = [
  'slug',
  'location',
  'locationLabel',
  'locationLat',
  'locationLng',
  'priority',
  'maxKeys',
  'allowedTierIds',
  'prometheusUrl',
  'isActive',
] as const;

/** A slug from a name: lowercase letters, digits and single hyphens ("EU North 1" -> "eu-north-1"). */
export function slugOf(name: string): string {
  return name
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48)
    .replace(/-+$/, '');
}

/**
 * How many advanced fields differ from a new backend's (for the Advanced
 * fold's "(2 changed)"). The slug counts only when it is not the one the name
 * gives.
 */
export function advancedChanged(v: BackendFormValues): number {
  let n = 0;
  for (const k of ADVANCED_FIELDS) {
    if (k === 'slug') {
      if (v.slug.trim() && v.slug.trim() !== slugOf(v.name)) n++;
      continue;
    }
    if (k === 'prometheusUrl' && v.backend !== 'outline') continue;
    const a = v[k];
    const d = NEW_BACKEND[k];
    if (typeof a === 'string' ? a.trim() !== d : JSON.stringify(a) !== JSON.stringify(d)) n++;
  }
  return n;
}

/** The test-connection answer. */
export const TestResponse = z.union([
  z.object({ ok: z.literal(true), keyCount: z.number() }),
  z.object({ ok: z.literal(false), error: z.string() }),
]);

/**
 * The test-connection body, or what is missing. On an edit (`id`) blank
 * fields fall back server-side to the stored config, so an existing backend
 * is testable without retyping its secret.
 */
export function testBody(
  v: Pick<
    BackendFormValues,
    'backend' | 'baseUrl' | 'apiToken' | 'apiUrl' | 'websocketEnabled' | 'websocketDomain'
  >,
  id: string | null = null,
): Record<string, unknown> | { error: string } {
  if (v.backend === 'remnawave') {
    if (id)
      return {
        backend: v.backend,
        id,
        ...(v.baseUrl ? { baseUrl: v.baseUrl } : {}),
        ...(v.apiToken ? { apiToken: v.apiToken } : {}),
      };
    if (!v.baseUrl.trim() || !v.apiToken.trim())
      return { error: 'Enter the address and an API token to test.' };
    return { backend: v.backend, baseUrl: v.baseUrl.trim(), apiToken: v.apiToken.trim() };
  }
  const ws = { websocketEnabled: v.websocketEnabled, websocketDomain: v.websocketDomain || null };
  if (id) return { backend: v.backend, id, ...(v.apiUrl ? { apiUrl: v.apiUrl } : {}), ...ws };
  if (!v.apiUrl.trim()) return { error: 'Enter the API URL to test.' };
  return { backend: v.backend, apiUrl: v.apiUrl.trim(), ...ws };
}

/**
 * The create or edit payload (without `backend`: the type is fixed once
 * created, and a create adds it). Throws on a half-filled or unreadable pair
 * of map coordinates.
 */
export function backendPayload(v: BackendFormValues): Record<string, unknown> {
  const out: Record<string, unknown> = {
    name: v.name.trim(),
    slug: v.slug.trim(),
    isActive: v.isActive,
    priority: v.priority,
  };
  // Blank clears the location (the backend drops out of the member picker).
  out.location = v.location.trim() || null;
  out.locationLabel = v.locationLabel.trim() || null;
  // Coordinates travel as a pair: both parsed, or both null (no map dot).
  const latRaw = v.locationLat.trim();
  const lngRaw = v.locationLng.trim();
  if ((latRaw === '') !== (lngRaw === ''))
    throw new Error('Enter both map coordinates (or clear both)');
  const lat = latRaw === '' ? null : Number(latRaw);
  const lng = lngRaw === '' ? null : Number(lngRaw);
  if ((lat != null && !Number.isFinite(lat)) || (lng != null && !Number.isFinite(lng)))
    throw new Error('Map coordinates must be decimal numbers (e.g. 39.1 and -94.6)');
  out.locationLat = lat;
  out.locationLng = lng;
  // Blank = no cap; a positive integer sets it.
  const max = parseInt(v.maxKeys.trim(), 10);
  out.maxKeys = Number.isInteger(max) && max >= 1 ? max : null;
  out.allowedTierIds = v.allowedTierIds;
  if (v.backend === 'remnawave') {
    if (v.baseUrl) out.baseUrl = v.baseUrl.trim();
    if (v.apiToken) out.apiToken = v.apiToken.trim();
  } else {
    if (v.apiUrl) out.apiUrl = v.apiUrl.trim();
    out.websocketEnabled = v.websocketEnabled;
    out.websocketDomain = v.websocketDomain || null;
    out.prometheusUrl = v.prometheusUrl || null;
  }
  return out;
}

/** What a new backend still needs before it can be added, or null. */
export function newBackendProblem(v: BackendFormValues): string | null {
  if (!v.name.trim()) return 'Give it a name.';
  if (!(v.slug.trim() || slugOf(v.name))) return 'Give it a slug under Advanced.';
  if (v.backend === 'remnawave' && (!v.baseUrl.trim() || !v.apiToken.trim()))
    return 'Enter the address and an API token.';
  if (v.backend === 'outline' && !v.apiUrl.trim()) return 'Enter the API URL.';
  return null;
}
