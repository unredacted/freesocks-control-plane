<script lang="ts">
  /**
   * The checks from each country for one address: its line per checked country
   * (CountryLines) and a "Countries" menu with "Mark for a country" (the
   * operator's word, CountryMarkDialog) and "Check from every country now" (one
   * round, `POST countries/check`, throttled like a probe request). The menu
   * sits under the lines, left-aligned in one row with the caller's own
   * `actions` (link buttons, like an address's Details fold has), so it lines
   * up with them. While the checks are off and the address has no evidence or
   * mark, only `actions` render (nothing without them).
   *
   * Props:
   *   edgeId: string
   *   name: string                          the address, for the dialog title
   *   data: EdgeCountriesResponse | null    from `edgeCountriesQuery` (the caller's one read)
   *   actions?: Snippet                     the caller's link buttons, before the Countries menu
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import type { Snippet } from 'svelte';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { invalidateCountries, requestCountryCheck } from '@client/lib/edgesApi';
  import type { EdgeCountriesResponse } from '@shared/contracts/edges';
  import { countryCheckPending, noteCountryCheck } from '../lib/countryCheckRequests';
  import { edgeCountryLines, edgeHasCountryData, newestRoundAt } from '../lib/countryChecks';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import CountryLines from './CountryLines.svelte';
  import CountryMarkDialog from './CountryMarkDialog.svelte';

  interface Props {
    edgeId: string;
    name: string;
    data: EdgeCountriesResponse | null;
    actions?: Snippet;
  }
  let { edgeId, name, data, actions }: Props = $props();
  const qc = useQueryClient();

  const lines = $derived(edgeCountryLines(data, edgeId));
  // Evidence or a mark stays visible with the checks off (a mark never expires).
  const shown = $derived(
    !!data && data.countries.length > 0 && (data.enabled || edgeHasCountryData(data, edgeId)),
  );
  let now = $state(Date.now());
  $effect(() => {
    const t = setInterval(() => (now = Date.now()), 30_000);
    return () => clearInterval(t);
  });
  const checking = $derived(countryCheckPending(data, edgeId, now));
  const marks = $derived(
    (data?.marks ?? []).filter((m) => m.scope === 'edge' && m.edgeId === edgeId),
  );

  let markOpen = $state(false);
  let asking = $state(false);
  async function checkNow() {
    asking = true;
    // The newest round on record now: the answer is the first round newer than it.
    const before = newestRoundAt(data?.edges.find((e) => e.edgeId === edgeId));
    try {
      await requestCountryCheck(edgeId);
      noteCountryCheck(edgeId, before);
      invalidateCountries(qc);
      toast.success('Checking from every country. Results show as they come back.');
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      asking = false;
    }
  }
</script>

{#if shown && data}
  <div class="space-y-1.5">
    <CountryLines {lines} {checking} label={`${name} from each country`} />
    <div class="flex flex-wrap items-center gap-x-4">
      {@render actions?.()}
      <DropdownMenu.Root>
        <DropdownMenu.Trigger>
          {#snippet child({ props })}
            <Button
              {...props}
              variant="link"
              size="sm"
              class="h-auto min-h-11 gap-1 p-0 sm:min-h-0"
              aria-label={`Countries for ${name}`}
            >
              Countries <ChevronDown aria-hidden="true" />
            </Button>
          {/snippet}
        </DropdownMenu.Trigger>
        <DropdownMenu.Content align="start" class="w-60">
          <DropdownMenu.Item onSelect={() => (markOpen = true)}>
            Mark for a country
          </DropdownMenu.Item>
          <DropdownMenu.Item disabled={asking || checking || !data.enabled} onSelect={checkNow}>
            Check from every country now
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Root>
    </div>
  </div>
  <CountryMarkDialog
    bind:open={markOpen}
    scope="edge"
    ref={edgeId}
    {name}
    countries={data.countries}
    {marks}
    relaySlug={data.edges.find((e) => e.edgeId === edgeId)?.relaySlug ?? null}
  />
{:else if actions}
  <div class="flex flex-wrap items-center gap-x-4">{@render actions()}</div>
{/if}
