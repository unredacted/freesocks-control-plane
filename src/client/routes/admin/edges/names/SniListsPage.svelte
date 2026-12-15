<script lang="ts">
  // Bindings identify the backends even when a transport inventory is unavailable.
  // Fetch check history only for the expanded list.
  import { Input } from '@client/components/ui/input';
  import PagedRows from '../../servers/ui/PagedRows.svelte';
  import { createQueries } from '@tanstack/svelte-query';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { serverTreesQuery } from '@client/lib/serversApi';
  import { fetchTransports, sniKeys } from '@client/lib/sniApi';
  import { transportName } from '@client/lib/transportName';
  import { cn } from '@client/lib/utils';
  import type { SniTransport, SniTransportsView } from '../../../../../shared/contracts/sni';
  import { Button } from '@client/components/ui/button';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgesPaths } from '../lib/routes';
  import SnisHeader from './SnisHeader.svelte';
  import {
    listCard,
    transportBars,
    transportFacts,
    transportPill,
    usedFirst,
  } from './lib/snisModel';
  import { snisReader } from './lib/snisReader.svelte';
  import { namesStep } from './lib/transportWords';
  import { sniErrorWords } from './lib/words';

  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const read = snisReader();

  let filter = $state('');
  const query = $derived(filter.trim().toLowerCase());
  let expanded = $state('');
  const detail = $derived(read.details.details.find((d) => d.family.slug === expanded));
  const checked = $derived([
    ...new Set(detail?.bindings.map((b) => b.backendSlug).filter(Boolean)),
  ]);

  let backends = $derived([
    ...new Set(
      read.details.details.flatMap((d) => d.bindings.map((b) => b.backendSlug).filter(Boolean)),
    ),
  ]);
  const views = createQueries(() => ({
    queries: backends.map((slug) => ({
      queryKey: sniKeys.transports(slug),
      queryFn: () => fetchTransports(slug),
    })),
    combine: (rs) => rs.map((r) => ({ data: r.data ?? null, failed: r.isError, retry: r.refetch })),
  }));
  const trees = serverTreesQuery(() => checked);
  let byBackend = $derived(
    new Map(
      backends.map((slug, i) => [
        slug,
        {
          view: (views[i]?.data ?? null) as SniTransportsView | null,
          tree: trees[checked.indexOf(slug)]?.data ?? null,
        },
      ]),
    ),
  );
  const transportError = $derived(views.some((v) => v.failed));
  let allRead = $derived(backends.every((b) => byBackend.get(b)?.view));
  let transports = $derived(
    backends.flatMap((b) =>
      (byBackend.get(b)?.view?.transports ?? []).map((t) => ({ backend: b, t })),
    ),
  );

  let cards = $derived(
    read.details.details.map((d) => ({
      card: listCard(d, read.curated, read.ranks, allRead ? transports.map((x) => x.t) : null),
      backends: [...new Set(d.bindings.map((b) => b.backendSlug || 'Missing backend'))].sort(),
      using: transports.filter((x) => x.t.list?.slug === d.family.slug),
    })),
  );
  // A matching backend should remain visible when the row abbreviates a long list.
  function visibleBackends(slugs: string[]) {
    if (!query || slugs.length <= 3) return slugs;
    const matches = (s: string) => s.toLowerCase().includes(query);
    return [...slugs.filter(matches), ...slugs.filter((s) => !matches(s))];
  }
  // Lists no transport uses sink to the bottom and say "Not used".
  const rows = $derived(
    usedFirst(read.families.data?.families ?? [], (f) => f.bindings)
      .map((f) => ({
        f,
        entry: cards.find((c) => c.card.slug === f.slug),
      }))
      .filter(
        ({ f, entry }) =>
          !query ||
          [f.label, f.slug, f.target.address, f.network?.label, ...(entry?.backends ?? [])].some(
            (v) => v?.toLowerCase().includes(query),
          ),
      ),
  );
  const pillOf = (backend: string, t: SniTransport) => {
    const sw = byBackend.get(backend)?.view?.switches;
    return sw ? transportPill(namesStep(t, sw, null), t) : null;
  };
  const barsOf = (backend: string, t: SniTransport) =>
    transportBars(byBackend.get(backend)?.tree?.nodes ?? [], t);
</script>

<SnisHeader current="lists" />

{#if read.families.isPending}
  <div class="grid gap-2">
    <Skeleton class="h-16 w-full" /><Skeleton class="h-16 w-full" />
  </div>
{:else if read.families.isError}
  <p role="alert" class="text-destructive text-sm">
    Could not load SNI lists. {sniErrorWords(codeOf(read.families.error))}
  </p>
  <Button variant="outline" onclick={() => read.families.refetch()}>Retry</Button>
{:else if read.families.data?.families.length}
  {#if read.details.error || transportError}
    <div
      role="alert"
      class="bg-warning-soft mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg p-3 text-sm"
    >
      Some lists or transports could not be read.
      <Button
        variant="outline"
        onclick={() => {
          read.retryDetails();
          for (const v of views) if (v.failed) void v.retry();
        }}
      >
        Retry
      </Button>
    </div>
  {/if}
  <div class="mb-3 flex items-center gap-3 text-sm">
    <Input
      type="search"
      aria-label="Filter SNI lists"
      placeholder="Search lists, sites or backends"
      class="min-h-11 sm:max-w-sm sm:min-h-9"
      bind:value={filter}
    />
    {#if query}
      <span role="status" class="text-muted-foreground shrink-0">
        {rows.length} of {read.families.data.families.length}
      </span>
      <Button size="sm" variant="outline" onclick={() => (filter = '')}>Clear</Button>
    {/if}
  </div>
  {#if !rows.length}
    <p class="text-muted-foreground py-6 text-center text-sm" role="status">
      {read.details.pending ? 'Loading backends…' : 'No matching SNI lists.'}
    </p>
  {:else}
    {#key query}
      <PagedRows {rows} label="lists">
        {#snippet children(page)}
          <ul
            class="bg-card divide-y overflow-hidden rounded-xl border text-sm [overflow-wrap:anywhere]"
            aria-label="SNI lists"
          >
            {#each page as { f, entry } (f.id)}
              {@const open = expanded === f.slug}
              {@const slugs = visibleBackends(entry?.backends ?? [])}
              {@const failed = read.details.errorOf[f.slug]}
              {@const warnings = entry?.using.filter(
                ({ backend, t }) => pillOf(backend, t)?.kind === 'warn',
              ).length}
              <li>
                <div class="flex items-center gap-1 pe-2 hover:bg-accent/25">
                  <Link
                    href={edgesPaths.family(f.slug)}
                    class="group grid min-w-0 flex-1 items-center gap-x-4 gap-y-1 px-4 py-3 outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/50 sm:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)_auto]"
                  >
                    <div class="min-w-0">
                      <h2
                        class="font-semibold group-hover:underline"
                        class:text-muted-foreground={f.bindings === 0}
                      >
                        {f.label}
                      </h2>
                      <p class="text-muted-foreground mt-0.5 font-mono text-xs">
                        {f.target.address}:{f.target.port}{f.network ? ' · ' + f.network.label : ''}
                      </p>
                    </div>
                    {#if failed}
                      <span class="text-warning">List details unavailable</span>
                    {:else if !entry}
                      <Skeleton class="h-5 w-full max-w-36" />
                    {:else}
                      <div class="min-w-0 text-xs">
                        <div>
                          <span class="text-muted-foreground">
                            {slugs.length === 1 ? 'Backend' : 'Backends'}
                          </span>
                          <span class="font-medium">{slugs.slice(0, 3).join(', ') || 'None'}</span>
                          {#if slugs.length > 3}<span> +{slugs.length - 3}</span>{/if}
                        </div>
                        <div class="text-muted-foreground mt-0.5">
                          {f.bindings}
                          {f.bindings === 1 ? 'transport' : 'transports'} · {f.counts.total}
                          {f.counts.total === 1 ? 'SNI' : 'SNIs'}
                        </div>
                        {#if warnings}<span class="text-warning">
                            {warnings}
                            {warnings === 1 ? 'transport needs' : 'transports need'} attention
                          </span>{/if}
                      </div>
                      <StatusPill
                        kind={entry.card.pill.kind}
                        label={entry.card.pill.label}
                        class="justify-self-start sm:justify-self-end"
                      />
                    {/if}
                  </Link>
                  {#if entry}
                    <Button
                      variant="ghost"
                      size="icon"
                      class="size-11 shrink-0"
                      aria-label={`Details for ${f.label}`}
                      aria-expanded={open}
                      onclick={() => (expanded = open ? '' : f.slug)}
                    >
                      <ChevronRight
                        class={cn('size-4', open ? 'rotate-90' : 'rtl:rotate-180')}
                        aria-hidden="true"
                      />
                    </Button>
                  {/if}
                </div>
                {#if open && entry}
                  <div class="bg-muted/20 border-t py-3">
                    <div class="px-4 font-medium">{entry.card.usedBy}</div>
                    {#if slugs.length > 3}<p class="px-4 text-xs">{slugs.join(', ')}</p>{/if}
                    {#if f.counts.total && entry.card.countries.length > 0}
                      <ul
                        class="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 px-4 text-sm sm:px-[18px]"
                        aria-label="Usable by country"
                      >
                        <li class="text-muted-foreground text-xs self-center">
                          Eligible by country
                        </li>
                        {#each entry.card.countries as c (c.cc)}
                          <li class="inline-flex items-center gap-1.5" title={c.label}>
                            <Flag code={c.cc} size="sm" />
                            <span
                              class={cn(
                                'font-mono tabular-nums',
                                c.blocked > 0 && 'text-warning font-semibold',
                              )}
                              aria-hidden="true"
                            >
                              {c.works}
                            </span>
                            <span class="sr-only">{c.label}</span>
                          </li>
                        {/each}
                      </ul>
                    {/if}

                    <div class="mt-4 flex-1 border-t">
                      {#if f.bindings && transportError && !entry?.using.length}
                        <p class="text-warning px-4 py-3 text-sm">Transport details unavailable</p>
                      {:else if f.bindings > 0 && !allRead && !transportError}
                        <div class="px-4 py-3"><Skeleton class="h-8 w-full" /></div>
                      {:else if entry.using.length === 0}
                        <p class="text-muted-foreground px-4 py-3 text-sm sm:px-[18px]">
                          {f.bindings === 0
                            ? f.counts.total
                              ? 'Open the list to attach a REALITY transport.'
                              : 'Open this list to add or find names.'
                            : 'No matching transport in the latest backend inventory.'}
                        </p>
                      {:else}
                        <ul class="divide-y" aria-label={`Transports using ${f.label}`}>
                          {#each entry.using as { backend, t } (backend + '/' + t.transportUuid)}
                            {@const pill = pillOf(backend, t)}
                            {@const bars = barsOf(backend, t)}
                            <li
                              class="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-4 py-2.5 text-sm sm:px-[18px]"
                            >
                              <span class="min-w-0">
                                <span class="block [overflow-wrap:anywhere] font-medium">
                                  {transportName(t.tag)}
                                </span>
                                <span
                                  class="text-muted-foreground block [overflow-wrap:anywhere] text-xs"
                                >
                                  {transportFacts(t, backend)}
                                </span>
                              </span>
                              {#if pill}<StatusPill kind={pill.kind} label={pill.label} />{/if}
                              {#if bars}
                                <CheckBars states={bars} height={16} class="col-span-full" />
                              {/if}
                            </li>
                          {/each}
                        </ul>
                      {/if}
                    </div>
                  </div>
                {/if}
              </li>
            {/each}
          </ul>
        {/snippet}
      </PagedRows>
    {/key}
  {/if}
{/if}
