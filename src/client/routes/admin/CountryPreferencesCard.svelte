<script lang="ts">
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import ChevronUp from '@lucide/svelte/icons/chevron-up';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import X from '@lucide/svelte/icons/x';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { z } from 'zod';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import {
    adminCensoredCountriesQuery,
    appSettingsQuery,
    configQuery,
    queryKeys,
  } from '../../lib/queries';
  import { AppSettingsRecord } from '../../../shared/contracts/admin';
  import type {
    AdminConnectionMode,
    AdminConnectionModeFamily,
  } from '../../../shared/contracts/connectionModes';
  import { COUNTRY_CODES, countryName } from '../../lib/countries';
  import { adminModeFullName } from '../../lib/connectionModeCopy';
  import Link from '../../components/Link.svelte';
  import { edgesPaths } from './edges/lib/routes';
  import {
    MAX_PREFERENCE_COUNTRIES,
    MODE_SLOTS,
    moved,
    preferencePatch,
    preferenceRows,
    withRow,
    type CountryPreferenceRow,
  } from '../../lib/countryPreferences';

  /**
   * Suggested modes by country: per country, the modes the member picker
   * suggests (in order; the first the member's backend serves wins), saved as
   * `delivery.country.modes` in one PATCH. Each country's exit locations
   * (`delivery.country.exits`) are shown read only with a link to its
   * Preferences tab under Servers → Countries, where they are edited with its
   * edge locations (docs/edges.md "Country preferences"). The country is the
   * member's sign-up answer, else the one their request comes from.
   *
   * One extra row, "Everywhere else" (stored under the opt-out code `ZZ`):
   * modes for a member who answered "Somewhere else". Never a detected
   * country or no country at all (often a member on a VPN abroad). It has no
   * locations (exit locations are per country) and is listed last.
   */
  let { modes, families }: { modes: AdminConnectionMode[]; families: AdminConnectionModeFamily[] } =
    $props();

  const settings = appSettingsQuery();
  const censored = adminCensoredCountriesQuery();
  const cfg = configQuery();
  const qc = useQueryClient();

  const EVERYWHERE_ELSE = 'ZZ';
  let rows = $derived(
    preferenceRows(
      settings.data?.['delivery.country.modes'],
      settings.data?.['delivery.country.exits'],
      settings.data?.['delivery.auto.leaveOut'],
    ),
  );
  // The methods any bundle ("Automatic") combines: what a country may leave out.
  let bundleMembers = $derived([...new Set(modes.flatMap((m) => m.bundleModeSlugs ?? []))]);
  // "Everywhere else" reads as the catch-all it is: after every country.
  let shownRows = $derived([
    ...rows.filter((r) => r.country !== EVERYWHERE_ELSE),
    ...rows.filter((r) => r.country === EVERYWHERE_ELSE),
  ]);
  let steer = $derived(settings.data?.['delivery.country.steer'] === true);
  let listed = $derived((censored.data?.countries ?? []).map((c) => c.code));
  let locations = $derived(cfg.data?.locations ?? []);
  const locationLabel = (code: string) => locations.find((l) => l.code === code)?.label ?? code;
  const modeName = (slug: string) => {
    const m = modes.find((x) => x.id === slug);
    return m ? adminModeFullName(m, families) : `${slug} (gone)`;
  };
  const name = (code: string) => countryName(code, 'en');
  const rowLabel = (code: string) =>
    code === EVERYWHERE_ELSE ? 'Everywhere else' : `${code}, ${name(code)}`;

  // The row being edited (a copy), and whether it is new.
  let editing = $state<(CountryPreferenceRow & { isNew: boolean }) | null>(null);
  let addMode = $state('');

  function startNew() {
    const first = COUNTRY_CODES.find((c) => !rows.some((r) => r.country === c)) ?? 'IR';
    editing = { country: first, modes: [], locations: [], leaveOut: [], isNew: true };
  }
  function startEdit(r: CountryPreferenceRow) {
    editing = {
      ...r,
      modes: [...r.modes],
      locations: [...r.locations],
      leaveOut: [...r.leaveOut],
      isNew: false,
    };
  }

  const save = createMutation(() => ({
    mutationFn: async (next: CountryPreferenceRow[]) =>
      apiClient.patch(
        '/api/v1/admin/settings',
        preferencePatch(next),
        z.object({ settings: AppSettingsRecord }),
      ),
    onSuccess: () => {
      editing = null;
      void qc.invalidateQueries({ queryKey: queryKeys.adminSettings });
      toast.success('Country preferences saved');
    },
    onError: (err) => toast.error('Could not save', { description: apiErrorMessage(err) }),
  }));

  function commit() {
    if (!editing) return;
    const { isNew: _n, ...row } = editing;
    save.mutate(
      withRow(rows, row.country, row.modes.length === 0 && row.leaveOut.length === 0 ? null : row),
    );
  }

  let countryTaken = $derived(!!editing?.isNew && rows.some((r) => r.country === editing!.country));
  let modeChoices = $derived(modes.filter((m) => !editing?.modes.includes(m.id)));
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-lg flex flex-wrap items-center justify-between gap-2">
      <span>Suggested modes by country</span>
      {#if !editing}
        <Button
          size="sm"
          onclick={startNew}
          disabled={!settings.data || rows.length >= MAX_PREFERENCE_COUNTRIES}
        >
          Add country
        </Button>
      {/if}
    </CardTitle>
  </CardHeader>
  <CardContent class="space-y-4 text-sm">
    <p class="text-muted-foreground leading-snug">
      When a member's country is known (their answer at sign-up, else the country their request
      comes from), the mode picker puts these modes first, in order, and selects the first one their
      backend serves. "Everywhere else" is for members who answer "Somewhere else" only, never a
      detected country: people in censored countries often sign up through a VPN abroad. Countries
      without a row, and members with no answer, keep the status page's availability matrix, then
      the default mode.
    </p>
    <p class="text-muted-foreground leading-snug">
      Exit and address locations for a country are set on its Preferences, under
      <Link href={edgesPaths.countries()} class="text-primary font-medium hover:underline">
        Servers, Countries
      </Link>.
    </p>

    {#if settings.isPending}
      <Skeleton class="h-16 w-full" />
    {:else if rows.length === 0 && !editing}
      <p class="text-muted-foreground">No country has preferences yet.</p>
    {:else if rows.length > 0}
      <div class="overflow-x-auto">
        <table class="w-full text-left">
          <thead class="text-xs text-muted-foreground">
            <tr class="border-b border-border">
              <th class="py-2 pe-3 font-normal">Country</th>
              <th class="py-2 pe-3 font-normal">Suggested modes, in order</th>
              <th class="py-2 pe-3 font-normal">Exit locations</th>
              <th class="py-2"></th>
            </tr>
          </thead>
          <tbody>
            {#each shownRows as r (r.country)}
              <tr class="border-b border-border/60 align-top last:border-0">
                <td class="py-2.5 pe-3">
                  {#if r.country === EVERYWHERE_ELSE}
                    <span class="font-medium">Everywhere else</span>
                    <p class="text-xs text-muted-foreground">Members who answer "Somewhere else"</p>
                  {:else}
                    <span class="font-medium">{r.country}</span>
                    {name(r.country)}
                  {/if}
                </td>
                <td class="py-2.5 pe-3">
                  {#if r.modes.length === 0}
                    <span class="text-muted-foreground">Matrix, then default</span>
                  {:else}
                    <ol class="list-inside list-decimal">
                      {#each r.modes as m (m)}<li>{modeName(m)}</li>{/each}
                    </ol>
                  {/if}
                  {#if r.leaveOut.length > 0}
                    <p class="text-xs text-muted-foreground">
                      Automatic leaves out {r.leaveOut.map(modeName).join(', ')}
                    </p>
                  {/if}
                </td>
                <td class="py-2.5 pe-3">
                  {#if r.country === EVERYWHERE_ELSE}
                    <span class="text-muted-foreground">Not used</span>
                  {:else}
                    {#if r.locations.length === 0}
                      <span class="text-muted-foreground">Least loaded</span>
                    {:else}
                      <ol class="list-inside list-decimal">
                        {#each r.locations as l (l)}<li>{locationLabel(l)}</li>{/each}
                      </ol>
                    {/if}
                    {#if r.locations.length > 0 && !steer}
                      <p class="text-xs text-muted-foreground">
                        Not used: delivery by country is off.
                      </p>
                    {:else if r.locations.length > 0 && !listed.includes(r.country)}
                      <p class="text-xs text-muted-foreground">
                        Not on the censored-country list: used once it is.
                      </p>
                    {/if}
                    <Link
                      href={edgesPaths.country(r.country, { tab: 'preferences' })}
                      class="text-primary text-xs font-medium hover:underline"
                    >
                      Change on Preferences
                    </Link>
                  {/if}
                </td>
                <td class="py-2.5 text-end">
                  <Button size="sm" variant="outline" onclick={() => startEdit(r)}>Edit</Button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if editing}
      <div class="space-y-4 rounded-md border border-primary/60 p-4">
        <div class="flex flex-wrap items-end gap-3">
          <div>
            <label class="mb-1 block text-xs text-muted-foreground" for="cp-country">Country</label>
            {#if editing.isNew}
              <select
                id="cp-country"
                bind:value={editing.country}
                class="h-9 min-w-56 rounded-md border border-input bg-background px-2 text-sm"
              >
                <option
                  value={EVERYWHERE_ELSE}
                  disabled={rows.some((r) => r.country === EVERYWHERE_ELSE)}
                >
                  Everywhere else (members who answer "Somewhere else")
                </option>
                {#each COUNTRY_CODES as c (c)}
                  <option value={c} disabled={rows.some((r) => r.country === c)}>
                    {c}, {name(c)}
                  </option>
                {/each}
              </select>
            {:else}
              <p id="cp-country" class="font-medium">{rowLabel(editing.country)}</p>
            {/if}
          </div>
        </div>

        <div class="grid gap-6 md:grid-cols-2">
          <div class="space-y-2">
            <p class="font-medium">Suggested modes</p>
            <ol class="space-y-1.5">
              {#each editing.modes as m, i (m)}
                <li class="flex items-center gap-2 rounded-md border border-border px-2 py-1">
                  <span class="w-4 text-xs text-muted-foreground tabular-nums">{i + 1}</span>
                  <span class="flex-1">{modeName(m)}</span>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label="Move {modeName(m)} up"
                    disabled={i === 0}
                    onclick={() => editing && (editing.modes = moved(editing.modes, i, -1))}
                  >
                    <ChevronUp class="size-4" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label="Move {modeName(m)} down"
                    disabled={i === editing.modes.length - 1}
                    onclick={() => editing && (editing.modes = moved(editing.modes, i, 1))}
                  >
                    <ChevronDown class="size-4" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label="Remove {modeName(m)}"
                    onclick={() =>
                      editing && (editing.modes = editing.modes.filter((x) => x !== m))}
                  >
                    <X class="size-4" />
                  </Button>
                </li>
              {/each}
            </ol>
            {#if editing.modes.length < MODE_SLOTS && modeChoices.length > 0}
              <select
                aria-label="Add a mode"
                bind:value={addMode}
                onchange={() => {
                  if (editing && addMode) editing.modes = [...editing.modes, addMode];
                  addMode = '';
                }}
                class="h-9 w-full rounded-md border border-dashed border-input bg-background px-2 text-sm"
              >
                <option value="">Add a mode…</option>
                {#each modeChoices as m (m.id)}
                  <option value={m.id}>
                    {adminModeFullName(m, families)}{m.enabled ? '' : ' (disabled)'}
                  </option>
                {/each}
              </select>
            {/if}
            <p class="text-xs text-muted-foreground">
              A disabled mode, or one with no node for the member's backend, is skipped.
            </p>
            {#if bundleMembers.length > 0}
              <fieldset class="space-y-1.5 pt-2">
                <legend class="font-medium">Automatic leaves out</legend>
                {#each bundleMembers as m (m)}
                  <label class="flex min-h-8 items-center gap-2">
                    <input
                      type="checkbox"
                      checked={editing.leaveOut.includes(m)}
                      onchange={(e) => {
                        if (!editing) return;
                        const on = (e.currentTarget as HTMLInputElement).checked;
                        editing.leaveOut = on
                          ? [...editing.leaveOut, m]
                          : editing.leaveOut.filter((x) => x !== m);
                      }}
                    />
                    {modeName(m)}
                  </label>
                {/each}
                <p class="text-xs text-muted-foreground">
                  New keys of members in this country get no connection of these methods. Existing
                  keys keep theirs. Leaving out every method leaves out none.
                </p>
              </fieldset>
            {/if}
          </div>

          {#if editing.country !== EVERYWHERE_ELSE}
            <div class="space-y-2">
              <p class="font-medium">Exit locations</p>
              <p class="text-muted-foreground">
                {editing.locations.length === 0
                  ? 'Least loaded'
                  : editing.locations.map(locationLabel).join(', then ')}
              </p>
              <Link
                href={edgesPaths.country(editing.country, { tab: 'preferences' })}
                class="text-primary text-xs font-medium hover:underline"
              >
                Change on {name(editing.country)}'s Preferences
              </Link>
            </div>
          {/if}
        </div>

        <div class="flex flex-wrap justify-between gap-2">
          <div>
            {#if !editing.isNew}
              <Button
                variant="ghost"
                class="text-destructive hover:text-destructive"
                disabled={save.isPending}
                onclick={() => editing && save.mutate(withRow(rows, editing.country, null))}
              >
                {editing.country === EVERYWHERE_ELSE ? 'Remove row' : 'Clear modes'}
              </Button>
            {/if}
          </div>
          <div class="flex gap-2">
            <Button variant="outline" onclick={() => (editing = null)} disabled={save.isPending}>
              Cancel
            </Button>
            <Button onclick={commit} disabled={save.isPending || countryTaken}>
              {save.isPending ? 'Saving…' : 'Save'}
            </Button>
          </div>
        </div>
      </div>
    {/if}
  </CardContent>
</Card>
