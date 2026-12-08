<script lang="ts">
  /**
   * SNIs -> SNI lists (`/admin/servers/snis/lists`): each SNI list as a card.
   * Its head is the list's name and ONE pill (off, how many SNIs are blocked,
   * not used yet, or how many work); under it which transports use it, on how
   * many nodes, and how many of its SNIs work in each censored country (amber
   * where some are blocked there). Then each transport that uses it: its name,
   * backend, port and node count, its 24 h check bars where the node checks
   * have them, and one pill. The whole card opens the list's page.
   *
   * Counts come from lib/snisModel.ts `listCard`, the same groups the list's
   * page draws, so a card's "2 blocked" is the page's Blocked 2.
   */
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
  import AddSniListDialog from './AddSniListDialog.svelte';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import EmptyState from '../../servers/ui/EmptyState.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgesPaths } from '../lib/routes';
  import SnisHeader from './SnisHeader.svelte';
  import { listCard, transportBars, transportFacts, transportPill } from './lib/snisModel';
  import { snisReader } from './lib/snisReader.svelte';
  import { namesStep } from './lib/transportWords';
  import { sniErrorWords } from './lib/words';

  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const read = snisReader();

  // The backends any list is used on: their transports and their nodes' checks.
  let backends = $derived([
    ...new Set(read.details.details.flatMap((d) => d.bindings.map((b) => b.backendSlug))),
  ]);
  const views = createQueries(() => ({
    queries: backends.map((slug) => ({
      queryKey: sniKeys.transports(slug),
      queryFn: () => fetchTransports(slug),
    })),
    combine: (rs) => rs.map((r) => r.data ?? null),
  }));
  const trees = serverTreesQuery(() => backends);
  let byBackend = $derived(
    new Map(
      backends.map((slug, i) => [
        slug,
        { view: (views[i] ?? null) as SniTransportsView | null, tree: trees[i]?.data ?? null },
      ]),
    ),
  );
  let allRead = $derived(backends.every((b) => byBackend.get(b)?.view));
  let transports = $derived(
    backends.flatMap((b) =>
      (byBackend.get(b)?.view?.transports ?? []).map((t) => ({ backend: b, t })),
    ),
  );

  let cards = $derived(
    read.details.details.map((d) => ({
      card: listCard(d, read.curated, read.ranks, allRead ? transports.map((x) => x.t) : null),
      using: transports.filter((x) => x.t.list?.slug === d.family.slug),
    })),
  );
  let line = $derived(
    `${cards.length} ${cards.length === 1 ? 'SNI list' : 'SNI lists'} · REALITY borrows these names, and each node shows them in turn`,
  );

  const pillOf = (backend: string, t: SniTransport) => {
    const sw = byBackend.get(backend)?.view?.switches;
    return sw ? transportPill(namesStep(t, sw, null), t) : null;
  };
  const barsOf = (backend: string, t: SniTransport) =>
    transportBars(byBackend.get(backend)?.tree?.nodes ?? [], t);

  let addOpen = $state(false);
</script>

<SnisHeader current="lists" {line} />

{#if read.families.isPending}
  <div class="grid gap-4 md:grid-cols-2">
    <Skeleton class="h-48 w-full" /><Skeleton class="h-48 w-full" />
  </div>
{:else if read.families.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(read.families.error))}</p>
{:else if (read.families.data?.families.length ?? 0) === 0}
  <EmptyState
    title="No SNI list yet"
    body="A REALITY transport borrows the names on an SNI list. Make one with its cover site; FCP checks every name against it before a member gets it."
    action={{ label: 'New SNI list', onclick: () => (addOpen = true) }}
  />
{:else}
  <ul class="grid gap-4 md:grid-cols-2" aria-label="SNI lists">
    {#each read.families.data?.families ?? [] as f (f.id)}
      {@const entry = cards.find((c) => c.card.slug === f.slug)}
      <li
        class="bg-card hover:border-primary/40 relative flex flex-col rounded-xl border transition-colors"
      >
        <div class="flex items-start gap-3 px-4 pt-4 sm:px-[18px]">
          <div class="min-w-0 flex-1">
            <h2 class="flex flex-wrap items-center gap-2">
              <Link
                href={edgesPaths.family(f.slug)}
                class="focus-visible:ring-ring/50 rounded-sm text-base font-semibold outline-none after:absolute after:inset-0 after:rounded-xl focus-visible:ring-3"
              >
                {f.label}
              </Link>
              {#if entry}
                <StatusPill kind={entry.card.pill.kind} label={entry.card.pill.label} />
              {/if}
            </h2>
            <p class="text-muted-foreground mt-0.5 text-sm">
              {entry?.card.usedBy ?? ''}
            </p>
            <p class="text-muted-foreground/80 mt-0.5 truncate font-mono text-xs">
              {f.target.address}:{f.target.port}{f.network ? ` · ${f.network.label}` : ''}
            </p>
          </div>
          <ChevronRight
            class="text-muted-foreground/70 mt-1 size-4 shrink-0 rtl:rotate-180"
            aria-hidden="true"
          />
        </div>

        {#if entry && entry.card.countries.length > 0}
          <ul
            class="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 px-4 text-sm sm:px-[18px]"
            aria-label="Works in"
          >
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
        {:else if !entry}
          <div class="px-4 pt-3 sm:px-[18px]"><Skeleton class="h-4 w-48" /></div>
        {/if}

        <div class="mt-4 flex-1 border-t">
          {#if !entry || (f.bindings > 0 && !allRead)}
            <div class="px-4 py-3"><Skeleton class="h-8 w-full" /></div>
          {:else if entry.using.length === 0}
            <p class="text-muted-foreground px-4 py-3 text-sm sm:px-[18px]">
              {f.bindings === 0
                ? 'No transport uses it yet. Open a node’s REALITY transport and choose Add an SNI list, or pick one on the list’s page.'
                : 'Its transports are not on any backend as Servers last read them.'}
            </p>
          {:else}
            <ul class="divide-y" aria-label={`Transports using ${f.label}`}>
              {#each entry.using as { backend, t } (t.transportUuid)}
                {@const pill = pillOf(backend, t)}
                {@const bars = barsOf(backend, t)}
                <li
                  class="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-4 py-2.5 text-sm sm:px-[18px]"
                >
                  <span class="min-w-0">
                    <span class="block truncate font-medium">{transportName(t.tag)}</span>
                    <span class="text-muted-foreground block truncate text-xs">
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
      </li>
    {/each}
  </ul>
{/if}

<AddSniListDialog bind:open={addOpen} />
