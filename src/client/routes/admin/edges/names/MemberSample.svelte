<script lang="ts">
  /**
   * Preview one synthetic member's configuration in app order. The selected
   * transport is local to the preview, so changing it keeps the same member.
   * A list page supplies a list and offers a country picker. Country pages
   * pass a fixed country (null for no country preference).
   *
   * When the member's first SNI shares one priority with others in the order
   * that applies (lib/ties.ts), a line under it says so: the order an operator
   * sets is not the order every member gets.
   */
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Shuffle from '@lucide/svelte/icons/shuffle';
  import UserRound from '@lucide/svelte/icons/user-round';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { sampleQuery } from '@client/lib/sniApi';
  import { createQuery } from '@tanstack/svelte-query';
  import { fetchSniPreferences, sniPreferenceKeys } from '@client/lib/sniPreferencesApi';
  import { SNI_PREFERENCE_EVERYWHERE as EVERYWHERE } from '@shared/contracts/sniPreferences';
  import type { SniSamplePort } from '@shared/contracts/sni';
  import type { CountryViewOrigin } from '@shared/contracts/edges';
  import Card from '../../servers/ui/Card.svelte';
  import {
    endpointWords,
    groupNotHanded,
    modeOption,
    moreWords,
    noPortsWords,
    portKeysWords,
    portTitle,
    sampleFootnote,
    sampleLine,
    skipWords,
  } from './lib/sampleWords';
  import { sampleTieWords, usableOn } from './lib/ties';
  import { sniErrorWords } from './lib/words';

  let {
    list,
    origins,
    country: fixedCountry,
    onFix,
  }: {
    list?: string;
    origins?: CountryViewOrigin[];
    country?: string | null;
    onFix?: (sni: string) => void;
  } = $props();
  const uid = $props.id();
  const SELECT =
    'border-input bg-background min-h-11 sm:min-h-9 w-full min-w-0 rounded-md border px-2 py-1.5 text-sm';
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  let picked = $state('');
  let mode = $state('');
  let client = $state('');
  let seed = $state(1);
  let selected = $state('');
  let country = $derived(fixedCountry === undefined ? picked : (fixedCountry ?? ''));
  const sample = sampleQuery(() => ({
    ...(list ? { list } : {}),
    ...(country ? { country } : {}),
    ...(mode ? { mode } : {}),
    ...(client ? { client } : {}),
    seed: String(seed),
  }));
  const s = $derived(sample.data);
  const portId = (port: SniSamplePort) => JSON.stringify([port.relaySlug, port.listenerKey]);
  const port = $derived(s?.ports.find((p) => portId(p) === selected) ?? s?.ports[0]);
  // The orders that shape a member's first SNI: the country's, else Everywhere's.
  // Read only when there is a first SNI to explain.
  const firstName = $derived(port?.endpoints.find((e) => e.first)?.names[0] ?? null);
  const ordered = $derived(!!s?.country && s.namesByCountry && !!firstName);
  const orderQuery = (cc: () => string) =>
    createQuery(() => ({
      queryKey: sniPreferenceKeys.country(cc()),
      queryFn: () => fetchSniPreferences(cc()),
      enabled: ordered,
    }));
  const countryOrder = orderQuery(() => s?.country ?? EVERYWHERE);
  const everywhereOrder = orderQuery(() => EVERYWHERE);
  const tieOf = (first: string, on: SniSamplePort) =>
    ordered ? sampleTieWords(first, [countryOrder.data, everywhereOrder.data], usableOn(on)) : null;
</script>

<Card label="What a member gets" icon={UserRound} class="text-sm [overflow-wrap:anywhere]">
  {#snippet right()}
    <Button
      variant="outline"
      size="sm"
      class="text-foreground min-h-11 sm:min-h-8"
      disabled={sample.isPending}
      onclick={() => (seed += 1)}
    >
      <Shuffle class="size-3.5" aria-hidden="true" />
      <span class="sm:hidden">Try another</span><span class="hidden sm:inline">
        Try another member
      </span>
    </Button>
  {/snippet}

  <div
    class="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-x-3 gap-y-2 border-t px-4 py-3 sm:flex sm:flex-wrap sm:items-center sm:gap-x-4 sm:px-[18px]"
  >
    {#if fixedCountry === undefined}
      <label class="col-span-2 flex min-w-0 items-center gap-2" for={`${uid}-country`}>
        <span class="text-muted-foreground shrink-0">Country</span>
        <select id={`${uid}-country`} bind:value={picked} class={SELECT}>
          <option value="">None</option>
          {#each s?.countries ?? [] as c (c)}
            <option value={c}>{c}</option>
          {/each}
        </select>
      </label>
    {/if}
    <label class="grid min-w-0 max-w-full items-center gap-1 sm:flex sm:gap-2" for={`${uid}-mode`}>
      <span class="text-muted-foreground shrink-0">Mode</span>
      <select
        id={`${uid}-mode`}
        value={mode || (s?.mode?.slug ?? '')}
        onchange={(e) => (mode = e.currentTarget.value)}
        class={SELECT}
      >
        {#if !s?.mode}<option value="">Default</option>{/if}
        {#each s?.modes ?? [] as m (m.slug)}
          <option value={m.slug}>{modeOption(m)}</option>
        {/each}
      </select>
    </label>
    <label
      class="grid min-w-0 max-w-full items-center gap-1 sm:flex sm:gap-2"
      for={`${uid}-client`}
    >
      <span class="text-muted-foreground shrink-0">App</span>
      <select id={`${uid}-client`} bind:value={client} class={SELECT}>
        <option value="">Other</option>
        {#each (s?.clients ?? []).filter((c) => c !== 'other') as c (c)}
          <option value={c}>{c}</option>
        {/each}
      </select>
    </label>
    {#if s && s.ports.length && sampleLine(s)}
      <span class="text-muted-foreground col-span-2 text-[12.5px] sm:ms-auto">{sampleLine(s)}</span>
    {/if}
  </div>

  {#if sample.isPending}
    <Skeleton class="h-24 w-full" />
  {:else if sample.isError}
    <p class="text-destructive px-4 pb-4" role="alert">{sniErrorWords(codeOf(sample.error))}</p>
  {:else if s}
    {#if port}
      {@const p = port}
      {@const groups = groupNotHanded(p)}
      <div class="space-y-2 px-4 pb-3 sm:px-[18px]">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
          {#if s.ports.length > 1}
            <label
              class="grid w-full min-w-0 max-w-full items-center gap-1 sm:flex sm:w-auto sm:gap-2"
              for={`${uid}-port`}
            >
              <span class="text-muted-foreground shrink-0">Transport ({s.ports.length})</span>
              <select
                id={`${uid}-port`}
                value={portId(p)}
                onchange={(e) => (selected = e.currentTarget.value)}
                class={SELECT}
              >
                {#each s.ports as option (portId(option))}
                  <option value={portId(option)}>
                    {portTitle(option, origins)}{option.skip ? ' (no delivery)' : ''}
                  </option>
                {/each}
              </select>
            </label>
          {:else}
            <h3 class="font-medium">{portTitle(p, origins)}</h3>
          {/if}
          {#if p.keys !== null}
            <span
              class="text-[12.5px] tabular-nums sm:ms-auto"
              class:text-warning={p.keys === 0}
              class:text-muted-foreground={p.keys !== 0}
            >
              {portKeysWords(p.keys)}
            </span>
          {/if}
        </div>

        {#if p.skip}
          <p class="text-muted-foreground">{skipWords(p.skip)}</p>
        {:else if p.endpoints.length}
          <div
            class="bg-muted/35 grid divide-y rounded-lg border"
            class:sm:grid-cols-2={p.endpoints.length > 1}
            class:sm:divide-x={p.endpoints.length > 1}
            class:sm:divide-y-0={p.endpoints.length > 1}
            aria-live="polite"
          >
            {#each p.endpoints as e (e.edgeId)}
              <div class="min-w-0 space-y-1 px-3 py-2.5">
                <p class="text-muted-foreground flex flex-wrap items-center gap-x-2 text-[12.5px]">
                  <span class="font-semibold" class:text-primary={e.first}>
                    {e.first ? 'First' : 'Backup'}
                  </span>
                  {endpointWords(e)}
                </p>
                {#if e.names.length}
                  {@const tie = e.first ? tieOf(e.names[0]!, p) : null}
                  <!-- One priority shared: why this member's first SNI is not the order's first. -->
                  <ol
                    class="font-mono text-[13px]"
                    class:list-decimal={e.names.length > 1}
                    class:ms-5={e.names.length > 1}
                  >
                    {#each e.names as n (n)}<li>{n}</li>{/each}
                  </ol>
                  {#if tie}<p class="text-muted-foreground text-[12.5px]">{tie}</p>{/if}
                {:else if e.front}
                  <p class="font-mono text-[13px]">{e.front}</p>
                {:else}
                  <p class="text-muted-foreground">No SNI</p>
                {/if}
              </div>
            {/each}
          </div>
        {/if}

        {#key p}
          {#if groups.length}
            <details class="group text-[13px]">
              <summary
                class="text-muted-foreground hover:text-foreground flex min-h-11 cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 sm:min-h-8 [&::-webkit-details-marker]:hidden"
              >
                <span class="text-foreground inline-flex items-center gap-1 font-medium">
                  <ChevronRight
                    class="size-4 transition-transform group-open:rotate-90"
                    aria-hidden="true"
                  />
                  Other SNIs ({p.notHanded.length + p.notHandedMore})
                </span>
                {#each groups as g (g.reason)}
                  <span>{g.label} · {g.count}</span>
                {/each}
                {#if p.notHandedMore}<span>{moreWords(p.notHandedMore)}</span>{/if}
              </summary>
              <div class="divide-y">
                {#each groups as g (g.reason)}
                  <section class="space-y-1 py-2">
                    <h4 class="font-medium">{g.label} ({g.count})</h4>
                    {#each g.causes as cause (cause.why)}
                      <p class="text-muted-foreground">{cause.why}</p>
                      <ul class="grid gap-x-4 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
                        {#each cause.names as name (name)}
                          <li class="flex min-w-0 flex-wrap items-center gap-x-2">
                            <span class="font-mono">{name}</span>
                            {#if g.reason === 'cover_refuses' && onFix}
                              <Button
                                variant="link"
                                size="sm"
                                class="h-auto p-0"
                                onclick={() => onFix(name)}
                              >
                                Find a list for it
                              </Button>
                            {/if}
                          </li>
                        {/each}
                      </ul>
                    {/each}
                  </section>
                {/each}
              </div>
            </details>
          {:else if p.notHandedMore}
            <p class="text-muted-foreground">{moreWords(p.notHandedMore)}</p>
          {/if}
        {/key}
      </div>
    {:else}
      <p class="text-muted-foreground px-4 pb-4">{noPortsWords(!!list, s.unfrontedPorts)}</p>
    {/if}
    {#each sampleFootnote(s) as line (line)}
      <p class="text-muted-foreground border-t px-4 py-2 text-[12.5px]">{line}</p>
    {/each}
  {/if}
</Card>
