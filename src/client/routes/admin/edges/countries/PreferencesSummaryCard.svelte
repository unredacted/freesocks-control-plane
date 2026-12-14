<script lang="ts">
  /**
   * Countries -> "Country preferences": for every listed country (and any
   * other with a preference), where new keys exit and which edge locations
   * members there get first, each row linking to that country's Preferences
   * tab (CountryPreferences). Reads `GET countries/preferences`; no member count.
   */
  import Link from '@client/components/Link.svelte';
  import { countryName } from '@client/lib/countries';
  import { countryPreferencesSummaryQuery } from '@client/lib/edgesApi';
  import Card from '../../servers/ui/Card.svelte';
  import { edgesPaths } from '../lib/routes';
  import { edgeSummary, exitSummary } from './preferencesWords';

  const prefs = countryPreferencesSummaryQuery();
  const nameOf = (c: string) => countryName(c, 'en') || c;
</script>

<Card label="Country preferences" class="mt-5">
  {#if prefs.isPending}
    <p class="text-muted-foreground px-4 py-3 text-sm">Loading.</p>
  {:else if prefs.isError}
    <p class="text-destructive px-4 py-3 text-sm">
      Could not load preferences.
      <button class="min-h-11 underline" onclick={() => prefs.refetch()}>Try again</button>
    </p>
  {:else if prefs.data}
    {#if !prefs.data.steering}
      <p class="text-warning border-border/70 border-t px-4 py-2 text-[13px]">
        Delivery by country is off, so these do nothing yet.
      </p>
    {/if}
    <ul>
      {#each prefs.data.countries as c (c.country)}
        <li class="border-border/70 border-t">
          <Link
            href={edgesPaths.country(c.country, { tab: 'preferences' })}
            class="hover:bg-muted/40 flex min-h-11 items-center justify-between gap-3 px-4 py-2 text-sm"
          >
            <span class="min-w-0">
              <span class="font-medium">
                {nameOf(c.country)}{#if !c.listed}
                  <span class="text-muted-foreground font-normal"> (not on the list)</span>{/if}
              </span>
              <span class="text-muted-foreground block text-[13px]">
                Exit: {exitSummary(c)} · Address locations: {edgeSummary(c)}
              </span>
            </span>
            <span class="text-primary shrink-0 text-[13px] font-medium">Change</span>
          </Link>
        </li>
      {/each}
    </ul>
  {/if}
</Card>
