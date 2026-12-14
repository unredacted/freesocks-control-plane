/**
 * Country preferences (pure; unit-tested): one country's exit locations and the
 * edge locations meant for it, read and edited together (convex/countryPreferences.ts,
 * docs/edges.md "Country preferences"). Both halves keep their own storage and
 * rules: exits are `delivery.country.exits` (lib/countryExits.ts), edge
 * locations are each location's `forCountries` (lib/edges/meantFor.ts). This
 * file only turns a location row into a choice for one country and a wanted
 * set of locations into the per-location edits.
 */
import { MAX_MEANT_FOR } from './edges/meantFor';

/** Why a location's box cannot change for this country (null: it can). */
export type LocationLock =
  /** Only for its countries, and this is its last one: switch that off first. */
  | 'only_last'
  /** Already meant for the most countries a location may hold. */
  | 'full'
  /** The country is not on the censored-country list, so it cannot be added. */
  | 'unlisted';

export interface LocationRowLike {
  _id: string;
  accountId: string;
  provider: string;
  label: string;
  enabled: boolean;
  forCountries?: { codes: string[]; only?: unknown } | undefined;
  memberPlace?: { name?: string; country?: string } | undefined;
}

export interface LocationChoice {
  locationId: string;
  accountId: string;
  accountName: string;
  provider: string;
  label: string;
  /** The country the operator says the place is in (a flag), else null. */
  place: string | null;
  enabled: boolean;
  /** Addresses there in use now (active and published), capped by the scan. */
  inUse: number;
  /** Meant for this country now. */
  meantFor: boolean;
  /** The other countries it is meant for. */
  others: string[];
  /** Its addresses are only for its countries. */
  only: boolean;
  locked: LocationLock | null;
}

export function locationChoice(
  row: LocationRowLike,
  account: { name: string } | null,
  country: string,
  listed: boolean,
  inUse: number,
): LocationChoice {
  const codes = row.forCountries?.codes ?? [];
  const meantFor = codes.includes(country);
  const only = !!row.forCountries?.only;
  const locked: LocationLock | null = meantFor
    ? only && codes.length === 1
      ? 'only_last'
      : null
    : !listed
      ? 'unlisted'
      : codes.length >= MAX_MEANT_FOR
        ? 'full'
        : null;
  return {
    locationId: row._id,
    accountId: row.accountId,
    accountName: account?.name ?? row.provider,
    provider: row.provider,
    label: row.label,
    place: row.memberPlace?.country ?? null,
    enabled: row.enabled,
    inUse,
    meantFor,
    others: codes.filter((c) => c !== country),
    only,
    locked,
  };
}

/** Shown: enabled locations, and any meant for the country (so it can be cleared). By account, then name. */
export function sortChoices(choices: readonly LocationChoice[]): LocationChoice[] {
  return choices
    .filter((c) => c.enabled || c.meantFor)
    .slice()
    .sort(
      (a, b) =>
        a.accountName.localeCompare(b.accountName) ||
        a.label.localeCompare(b.label) ||
        a.locationId.localeCompare(b.locationId),
    );
}

export type LocationEditsResult<R> =
  { ok: true; edits: Array<{ row: R; codes: string[] }> } | { ok: false; unknown: string };

/**
 * The per-location edits that make exactly `want` the locations meant for
 * `country`: the country added where it is wanted and missing, removed where
 * it is there and not wanted, every other country left in place. An id that
 * names no location is refused (nothing is written).
 */
export function locationEdits<R extends LocationRowLike>(
  rows: readonly R[],
  country: string,
  want: readonly string[],
): LocationEditsResult<R> {
  const ids = new Set(rows.map((r) => r._id));
  const unknown = want.find((id) => !ids.has(id));
  if (unknown !== undefined) return { ok: false, unknown };
  const wanted = new Set(want);
  const edits: Array<{ row: R; codes: string[] }> = [];
  for (const row of rows) {
    const codes = row.forCountries?.codes ?? [];
    const has = codes.includes(country);
    if (has === wanted.has(row._id)) continue;
    edits.push({ row, codes: has ? codes.filter((c) => c !== country) : [...codes, country] });
  }
  return { ok: true, edits };
}
