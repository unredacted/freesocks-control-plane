<script lang="ts">
  /**
   * The country page's "Exit": where new keys on Automatic of members who
   * chose this country themselves go (`delivery.country.exits`, docs/edges.md
   * "Exit location by country"), and this country's row of it. Save sends the
   * whole setting with only this row changed, in one `PATCH
   * /api/v1/admin/settings`. The Delivery card in Settings edits every
   * country's row, plus the switch that makes the rows count.
   *
   * Props:
   *   code: string                 the country (ISO 3166-1 alpha-2)
   *   view: CountryViewResponse
   */
  import { z } from 'zod';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
  } from '@client/components/ui/card';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { apiClient } from '@client/lib/api';
  import { apiErrorMessage } from '@client/lib/errors';
  import { appSettingsQuery, configQuery, queryKeys } from '@client/lib/queries';
  import { edgeKeys } from '@client/lib/edgesApi';
  import { EXIT_SLOTS, exitRows, slotsOf, withSlot } from '@client/lib/countryExits';
  import { AppSettingsRecord } from '@shared/contracts/admin';
  import type { CountryViewResponse } from '@shared/contracts/edges';
  import { edgesPaths } from '../lib/routes';
  import { withExitRow } from './delivery';
  import { countryLabel } from './words';

  interface Props {
    code: string;
    view: CountryViewResponse;
  }
  let { code, view: v }: Props = $props();
  const uid = $props.id();
  const qc = useQueryClient();
  const settings = appSettingsQuery();
  const cfg = configQuery();
  const name = $derived(countryLabel(code));

  const stored = $derived(exitRows(settings.data?.['delivery.country.exits']));
  // This country's slots while edited (null: as stored).
  let draft = $state<string[] | null>(null);
  const slots = $derived(draft ?? slotsOf(stored, code));
  const dirty = $derived(
    draft !== null && JSON.stringify(draft) !== JSON.stringify(slotsOf(stored, code)),
  );

  function pick(i: number, value: string) {
    // Close the slots up the way the stored setting will (no gaps, no repeats).
    const row = withSlot([{ country: code, locations: slots.filter(Boolean) }], code, i, value);
    draft = slotsOf(row, code);
  }

  const save = createMutation(() => ({
    // This country's row on top of the rows on record (the others untouched).
    mutationFn: (next: string[]) =>
      apiClient.patch(
        '/api/v1/admin/settings',
        { 'delivery.country.exits': withExitRow(stored, code, next) },
        z.object({ settings: AppSettingsRecord }),
      ),
    onSuccess: () => {
      draft = null;
      void qc.invalidateQueries({ queryKey: queryKeys.adminSettings });
      void qc.invalidateQueries({ queryKey: edgeKeys.countries });
      toast.success(`Exit for ${name} saved`);
    },
    onError: (err) => toast.error('Could not save the exit', { description: apiErrorMessage(err) }),
  }));
</script>

<Card>
  <CardHeader>
    <CardTitle class="text-base">Exit for {name}</CardTitle>
    <CardDescription>
      {v.exits.length && v.switches.steering && v.listed
        ? `Current order · ${v.exits.map((e) => e.label).join(' → ')}`
        : 'Automatic currently uses the least-loaded location.'}
    </CardDescription>
  </CardHeader>
  <CardContent class="space-y-3 text-sm">
    {#if settings.isPending || cfg.isPending}
      <Skeleton class="h-10 w-full" />
    {:else if settings.isError || cfg.isError}
      <p class="text-destructive">
        Could not load exit choices. {apiErrorMessage(settings.error ?? cfg.error)}
      </p>
      <Button variant="outline" onclick={() => Promise.all([settings.refetch(), cfg.refetch()])}>
        Try again
      </Button>
    {:else}
      {#if !v.listed}
        <p class="text-muted-foreground">
          {name} is not on the censored-country list, so a row here is not used until it is.
        </p>
      {/if}
      <p>
        Applies to new keys on Automatic when members chose this country themselves. Guessed
        countries and existing keys are unaffected.
      </p>
      {#if !v.switches.steering}
        <p class="text-warning">
          Ordering by country is off. Saving this order will not activate it.
        </p>
      {/if}
      <div class="grid gap-3 sm:grid-cols-3">
        {#each Array.from({ length: EXIT_SLOTS }, (_, i) => i) as i (i)}
          <div class="min-w-0">
            <label class="mb-1 block text-[13px] font-medium" for={`${uid}-slot-${i}`}>
              {i === 0 ? 'First choice' : `Fallback ${i}`}
            </label>
            <select
              id={`${uid}-slot-${i}`}
              aria-label={`${name}: location ${i + 1}`}
              class="border-input bg-background h-11 w-full sm:h-9 rounded-md border px-2 text-sm"
              value={slots[i]}
              disabled={save.isPending || (i > 0 && !slots[i - 1])}
              onchange={(e) => pick(i, e.currentTarget.value)}
            >
              <option value="">{i === 0 ? 'Least loaded' : 'None'}</option>
              {#each cfg.data?.locations ?? [] as l (l.code)}
                <option value={l.code}>{l.label}</option>
              {/each}
            </select>
          </div>
        {/each}
      </div>
      <p class="text-muted-foreground text-xs">
        The first location with capacity gets the key.
        <Link
          href={edgesPaths.settings({ group: 'countries' })}
          class="text-primary font-medium hover:underline"
        >
          Delivery settings
        </Link>
      </p>
      {#if save.isError && dirty}
        <p role="alert" class="text-destructive">
          Could not save the exit. {apiErrorMessage(save.error)} Your choices are still here.
        </p>
      {/if}
      <div class="flex flex-wrap justify-end gap-2 [&_button]:max-sm:min-h-11">
        {#if dirty}
          <Button variant="ghost" onclick={() => (draft = null)} disabled={save.isPending}>
            Undo changes
          </Button>
        {/if}
        <Button onclick={() => save.mutate(slots)} disabled={!dirty || save.isPending}>
          {save.isPending ? 'Saving…' : 'Save exit'}
        </Button>
      </div>
    {/if}
  </CardContent>
</Card>
