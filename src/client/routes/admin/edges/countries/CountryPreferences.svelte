<script lang="ts">
  /**
   * Country preferences for one country (docs/edges.md "Country preferences"):
   * which locations members there should prefer, in one place.
   *
   *   Exit locations  where new keys go (`delivery.country.exits`), in order
   *   Address locations  the provider locations whose addresses they get first
   *                   (each location's countries, "Locations meant for a country")
   *
   * Self-loading and reusable: the country page's Preferences tab shows it,
   * and any page can embed it or link to `edgesPaths.country(code, { tab:
   * 'preferences' })`. One Save sends both halves in one request
   * (`POST countries/{CC}/preferences`); before that, what the edge locations
   * would move is estimated (synthetic seats, nothing written).
   *
   * Props:
   *   code: string             the country (ISO 3166-1 alpha-2)
   *   onSaved?: () => void     after a save that changed something
   */
  import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
  } from '@client/components/ui/card';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Skeleton } from '@client/components/ui/skeleton';
  import InlineError from '@client/components/InlineError.svelte';
  import Link from '@client/components/Link.svelte';
  import { countryName } from '@client/lib/countries';
  import { queryKeys } from '@client/lib/queries';
  import {
    countryPreferencesQuery,
    edgeKeys,
    estimateCountryPreferences,
    invalidateProviders,
    saveCountryPreferences,
  } from '@client/lib/edgesApi';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { edgesPaths } from '../lib/routes';
  import {
    closeSlots,
    groupByAccount,
    locationMeta,
    lockWords,
    preferenceEstimateLines,
    sameSet,
    savedWords,
  } from './preferencesWords';

  interface Props {
    code: string;
    onSaved?: () => void;
  }
  let { code, onSaved }: Props = $props();

  const uid = $props.id();
  const qc = useQueryClient();
  const prefs = countryPreferencesQuery(() => code);
  const nameOf = (c: string) => countryName(c, 'en') || c;
  const name = $derived(nameOf(code));

  // Drafts (null: as stored). Exit slots are padded to maxExits with ''.
  let exitDraft = $state<string[] | null>(null);
  let edgeDraft = $state<string[] | null>(null);
  // A different country (an embedding page switching) starts from what is stored.
  $effect(() => {
    void code;
    exitDraft = null;
    edgeDraft = null;
  });

  const v = $derived(prefs.data);
  const storedSlots = $derived(
    v ? Array.from({ length: v.maxExits }, (_, i) => v.exits[i] ?? '') : [],
  );
  const slots = $derived(exitDraft ?? storedSlots);
  const storedEdges = $derived(
    (v?.edgeLocations ?? []).filter((l) => l.meantFor).map((l) => l.locationId),
  );
  const chosen = $derived(edgeDraft ?? storedEdges);
  const exitsDirty = $derived(!!v && JSON.stringify(closeSlots(slots)) !== JSON.stringify(v.exits));
  const edgesDirty = $derived(!!v && !sameSet(chosen, storedEdges));
  const dirty = $derived(exitsDirty || edgesDirty);
  const groups = $derived(groupByAccount(v?.edgeLocations ?? []));
  /** Exit choices, plus any stored code the catalog no longer has (so it shows). */
  const exitOptions = $derived.by(() => {
    const list = (v?.exitChoices ?? []).map((c) => ({
      code: c.code,
      label: c.online ? c.label : `${c.label} (offline)`,
    }));
    for (const c of v?.exits ?? [])
      if (!list.some((o) => o.code === c))
        list.push({ code: c, label: `${c} (not in the catalog)` });
    return list;
  });

  function pickSlot(i: number, value: string) {
    const next = [...slots];
    next[i] = value;
    const closed = closeSlots(next);
    exitDraft = Array.from({ length: v?.maxExits ?? 3 }, (_, k) => closed[k] ?? '');
  }
  function toggle(id: string, on: boolean) {
    const now = chosen.filter((x) => x !== id);
    edgeDraft = on ? [...now, id] : now;
  }
  function undo() {
    exitDraft = null;
    edgeDraft = null;
  }

  const estimate = createQuery(() => {
    const ids = [...chosen].sort();
    return {
      queryKey: [...edgeKeys.countryPreferences(code), 'estimate', ids],
      queryFn: () => estimateCountryPreferences(code, ids),
      enabled: edgesDirty,
      staleTime: 30_000,
    };
  });
  const lines = $derived(edgesDirty ? preferenceEstimateLines(estimate.data, name) : null);

  const save = createMutation(() => ({
    mutationFn: () =>
      saveCountryPreferences(code, {
        ...(exitsDirty ? { exits: closeSlots(slots) } : {}),
        ...(edgesDirty ? { edgeLocationIds: [...chosen] } : {}),
      }),
    onSuccess: (r) => {
      undo();
      void qc.invalidateQueries({ queryKey: edgeKeys.countries });
      void qc.invalidateQueries({ queryKey: queryKeys.adminSettings });
      if (r.locationsChanged > 0) invalidateProviders(qc);
      toast.success(savedWords(r, name));
      if (r.exitsChanged || r.locationsChanged > 0) onSaved?.();
    },
  }));
</script>

{#if prefs.isPending}
  <Skeleton class="h-48 w-full rounded-xl" />
{:else if prefs.isError}
  <p class="text-destructive text-sm">
    Could not load preferences for {name}. {edgeErrorMessage(prefs.error)}
    <button class="min-h-11 underline" onclick={() => prefs.refetch()}>Try again</button>
  </p>
{:else if v}
  <div class="space-y-4">
    {#if !v.steering}
      <p class="text-warning text-sm" role="status">
        Delivery by country is off, so these preferences do nothing yet.
        <Link
          href={edgesPaths.settings({ group: 'countries' })}
          class="text-primary font-medium hover:underline"
        >
          Delivery settings
        </Link>
      </p>
    {/if}
    {#if !v.listed}
      <p class="text-muted-foreground text-sm">
        {name} is not on the censored-country list. Exit locations saved here are used once it is, and
        address locations can only be set for listed countries.
      </p>
    {/if}

    <Card>
      <CardHeader>
        <CardTitle class="text-base">Exit locations</CardTitle>
        <CardDescription>
          Where members' traffic leaves. A new key on Automatic from someone who chose {name}
          themselves goes to the first of these with room. Guessed countries and existing keys are not
          changed.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div class="grid gap-3 sm:grid-cols-3">
          {#each slots as slot, i (i)}
            <div class="min-w-0">
              <label class="mb-1 block text-[13px] font-medium" for={`${uid}-exit-${i}`}>
                {i === 0 ? 'First choice' : `Fallback ${i}`}
              </label>
              <select
                id={`${uid}-exit-${i}`}
                class="border-input bg-background h-11 w-full rounded-md border px-2 text-sm sm:h-9"
                value={slot}
                disabled={save.isPending || (i > 0 && !slots[i - 1])}
                onchange={(e) => pickSlot(i, e.currentTarget.value)}
              >
                <option value="">{i === 0 ? 'Least loaded' : 'None'}</option>
                {#each exitOptions as o (o.code)}
                  <option value={o.code}>{o.label}</option>
                {/each}
              </select>
            </div>
          {/each}
        </div>
      </CardContent>
    </Card>

    <Card>
      <CardHeader>
        <CardTitle class="text-base">Address locations</CardTitle>
        <CardDescription>
          Members in {name} get an address at these locations first, unless it is blocked there. This
          counts for guessed countries too.
        </CardDescription>
      </CardHeader>
      <CardContent class="space-y-4 text-sm">
        {#if groups.length === 0}
          <p class="text-muted-foreground">
            No provider location yet.
            <Link href={edgesPaths.providers()} class="text-primary font-medium hover:underline">
              Providers
            </Link>
          </p>
        {/if}
        {#each groups as g (g.accountId)}
          <fieldset class="space-y-1">
            <legend class="text-muted-foreground mb-1 text-xs font-medium tracking-wide uppercase">
              <Link
                href={edgesPaths.provider(g.accountId, { tab: 'locations' })}
                class="hover:underline"
              >
                {g.accountName}
              </Link>
            </legend>
            {#each g.locations as l (l.locationId)}
              {@const on = chosen.includes(l.locationId)}
              {@const lock = lockWords(l.locked, name)}
              {@const locked = !!l.locked && on === l.meantFor}
              <label class="flex min-h-11 items-start gap-2 py-1 sm:min-h-9">
                <Checkbox
                  class="mt-0.5"
                  checked={on}
                  disabled={save.isPending || locked}
                  onCheckedChange={(c) => toggle(l.locationId, c === true)}
                  aria-describedby={`${uid}-loc-${l.locationId}`}
                />
                <span class="min-w-0">
                  <span class="font-medium">{l.label}</span>
                  <span
                    id={`${uid}-loc-${l.locationId}`}
                    class="text-muted-foreground block text-xs"
                  >
                    {locationMeta(l, nameOf)}{#if locked && lock}. {lock}{/if}
                  </span>
                </span>
              </label>
            {/each}
          </fieldset>
        {/each}
        {#if lines}
          <div class="space-y-1 rounded-md border p-3 text-xs" aria-live="polite">
            {#each lines as line (line)}<p>{line}</p>{/each}
          </div>
        {:else if edgesDirty && estimate.isFetching}
          <p class="text-muted-foreground text-xs">Working out who would move.</p>
        {/if}
      </CardContent>
    </Card>

    {#if save.error}
      <InlineError message={`${edgeErrorMessage(save.error)} Your choices are still here.`} />
    {/if}
    <div class="flex flex-wrap justify-end gap-2 [&_button]:max-sm:min-h-11">
      {#if dirty}
        <Button variant="ghost" onclick={undo} disabled={save.isPending}>Undo changes</Button>
      {/if}
      <Button onclick={() => save.mutate()} disabled={!dirty || save.isPending}>
        {save.isPending ? 'Saving…' : 'Save preferences'}
      </Button>
    </div>
  </div>
{/if}
