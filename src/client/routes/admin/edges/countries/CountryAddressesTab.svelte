<script lang="ts">
  /**
   * The country page's Addresses tab: every address of every node as seen from
   * here, ways in (addresses in use) first and worst first, one state pill
   * each. A row opens into why it counts as it does and the evidence behind
   * that (countryWords.ts `addressRows`). Under it: the provider locations set
   * for this country and how each fares here.
   *
   * Props:
   *   code: string
   *   view: CountryViewResponse
   *   now: number
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import MapPin from '@lucide/svelte/icons/map-pin';
  import Waypoints from '@lucide/svelte/icons/waypoints';
  import Link from '@client/components/Link.svelte';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { cn } from '@client/lib/utils';
  import type { CountryViewResponse } from '@shared/contracts/edges';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import PagedRows from '../../servers/ui/PagedRows.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import { countryRuns } from './countryLinks';
  import { addressRows } from './countryWords';
  import { HANDED_SCOPE, meantForWords } from './words';

  interface Props {
    code: string;
    view: CountryViewResponse;
    now: number;
  }
  let { code, view, now }: Props = $props();

  const rows = $derived(addressRows(view, now));
  const inUse = $derived(rows.filter((r) => r.inUse).length);
  const all = searchParam('all');
  const restored = searchParam('address');
  let open = $derived(restored.value);
  let filter = $state('');
  let status = $state('');
  const query = $derived(filter.trim().toLowerCase());
  const matches = $derived(
    rows.filter(
      (r) =>
        (!status || r.pill.label === status) &&
        (!query ||
          [r.address, r.v6, r.node, r.nodeSlug, r.transport, r.use].some((v) =>
            v?.toLowerCase().includes(query),
          )),
    ),
  );
  const states = $derived([...new Set(rows.map((r) => r.pill.label))]);
</script>

<Card
  class="[&_[data-slot=card-head]]:flex-wrap"
  label="Addresses"
  icon={Waypoints}
  count={rows.length || null}
>
  {#snippet right()}<span>{inUse} published</span>{/snippet}
  {#if rows.length === 0}
    <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
      No node has an address yet.
    </p>
  {:else}
    {#if rows.length > 6 || query || status}
      <div class="flex flex-wrap gap-2 border-t px-4 py-2.5 sm:px-[18px]">
        <Input
          type="search"
          class="min-h-11 min-w-0 flex-1 basis-52 sm:min-h-9"
          placeholder="Address, node or transport"
          aria-label="Search addresses, nodes or transports"
          bind:value={filter}
        />
        <select
          aria-label="Address status"
          class="border-input bg-background min-h-11 max-w-full rounded-md border px-2 text-sm sm:min-h-9"
          bind:value={status}
        >
          <option value="">All statuses</option>
          {#each states as state (state)}<option value={state}>{state}</option>{/each}
          {#if status && !states.includes(status)}<option value={status}>{status}</option>{/if}
        </select>
      </div>
    {/if}
    {#key JSON.stringify([query, status, restored.value])}
      <PagedRows
        rows={matches}
        label="addresses"
        initialIndex={matches.findIndex((r) => r.id === restored.value)}
      >
        {#snippet children(page)}
          <ul class="border-border/70 border-t" aria-label={`Addresses from ${code}`}>
            {#each page as r (r.id)}
              {@const isOpen = open === r.id}
              <li class="border-border/70 border-b last:border-b-0">
                <button
                  type="button"
                  class={cn(
                    'focus-visible:ring-ring/50 grid w-full grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-x-3 gap-y-1 px-4 py-2.5 text-start outline-none focus-visible:ring-3 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_7rem_auto_auto] sm:px-[18px]',
                    isOpen ? 'bg-accent/40' : 'hover:bg-accent/30',
                    !r.inUse && 'opacity-80',
                  )}
                  aria-expanded={isOpen}
                  onclick={() => (open = isOpen ? '' : r.id)}
                >
                  <span class="min-w-0">
                    <span class="block break-all font-mono text-[12.5px]">{r.address}</span>
                    <span class="text-muted-foreground block text-[12px] [overflow-wrap:anywhere]">
                      {r.transport} · {r.use}{r.v6 ? ` · ${r.v6}` : ''}
                    </span>
                  </span>
                  <span
                    class="text-muted-foreground hidden break-all font-mono text-[12.5px] sm:block"
                  >
                    {r.node}
                  </span>
                  <span class="text-muted-foreground hidden text-[12.5px] tabular-nums sm:block">
                    {r.handed ? 'Sample · ' + r.handed : ''}
                  </span>
                  <StatusPill kind={r.pill.kind} label={r.pill.label} />
                  <ChevronDown
                    class={cn(
                      'text-muted-foreground size-4 transition-transform',
                      isOpen && 'rotate-180',
                    )}
                    aria-hidden="true"
                  />
                </button>
                {#if isOpen}
                  <div class="bg-accent/20 space-y-1.5 px-4 pt-1 pb-3 text-[13px] sm:px-[18px]">
                    <p class="text-muted-foreground m-0 sm:hidden">
                      {r.node}{r.handed ? ` · sample: ${r.handed}` : ''}
                    </p>
                    {#each r.why as line (line)}<p class="m-0">{line}</p>{/each}
                    <p class="text-muted-foreground m-0">
                      {r.lastAt
                        ? `Last checked from here ${relativeTime(r.lastAt, now)}.`
                        : 'Not checked from here yet.'}
                    </p>
                    <div class="flex flex-wrap items-center gap-x-4">
                      {#if r.target}
                        <Link
                          href={countryRuns(code, r.target, all.value === '1') +
                            '&address=' +
                            encodeURIComponent(r.id)}
                          data-run-target={r.target}
                          data-country={code}
                          class="text-primary inline-flex min-h-11 items-center font-medium hover:underline"
                        >
                          Run history
                        </Link>
                      {/if}
                      <Link
                        href={edgesPaths.node(r.nodeSlug)}
                        class="text-primary inline-flex min-h-11 items-center font-medium hover:underline"
                      >
                        Open its node
                      </Link>
                    </div>
                  </div>
                {/if}
              </li>
            {:else}
              <li class="text-muted-foreground py-3 text-center text-sm">
                No matching addresses.
                <Button
                  variant="link"
                  size="sm"
                  onclick={() => {
                    filter = '';
                    status = '';
                  }}
                >
                  Clear filters
                </Button>
              </li>
            {/each}
          </ul>
        {/snippet}
      </PagedRows>
    {/key}
  {/if}
  {#snippet foot()}{#if view.switches.render}{HANDED_SCOPE}{:else}Published addresses remain
      available for checks.{/if}{/snippet}
</Card>

<div class="mt-4">
  <Card label="Locations set for it" icon={MapPin} count={view.meantFor.length || null}>
    {#if view.meantFor.length === 0}
      <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
        No provider location is set for this country. Every location's addresses serve it.
      </p>
    {:else}
      {#each view.meantFor as l (l.locationId)}
        {@const w = meantForWords(l)}
        <KvRow label={l.label} hint={w.detail} keyWidth="160px">
          <StatusPill
            kind={l.blocked ? 'bad' : l.grade === 'proven' || l.mark === 'proven' ? 'ok' : 'muted'}
            label={l.blocked
              ? 'Blocked'
              : l.grade === 'proven' || l.mark === 'proven'
                ? 'Works'
                : 'Not known'}
            title={w.state}
          />
        </KvRow>
      {/each}
    {/if}
  </Card>
</div>
