<script lang="ts">
  /**
   * "What a member gets" (docs/edges.md "What a member gets"): one sample
   * member, in one country, of one connection mode, with one client's app,
   * run through the real assignment on every port. Per port: the address
   * they try first and the backup, each with the SNIs handed, in order; then
   * every SNI they were not handed, grouped by its one reason. "Try another
   * member" picks another sample member (the order of SNIs differs per member).
   *
   * Read only. On an SNI list's page (`list`) the ports are the list's; on a
   * country page (`country` fixed) every port that presents SNIs.
   *
   * Props:
   *   list?: string     an SNI list's slug
   *   country?: string | null  a fixed country (the country page, the SNIs page's
   *                     country bar); null: fixed to no country; absent: a picker
   *   onFix?: (sni) => void  "Find a list for it" on an SNI its cover site refuses
   * Wording lives in ./lib/sampleWords.ts (pure, unit-tested).
   */
  import { Button } from '@client/components/ui/button';
  import { Card, CardContent, CardHeader, CardTitle } from '@client/components/ui/card';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { sampleQuery } from '@client/lib/sniApi';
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
  import { sniErrorWords } from './lib/words';

  let {
    list,
    country: fixedCountry,
    onFix,
  }: { list?: string; country?: string | null; onFix?: (sni: string) => void } = $props();
  const uid = $props.id();
  const SELECT =
    'border-border bg-background min-h-9 min-w-0 max-w-full rounded-md border px-2 py-1.5 text-sm';
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  let picked = $state('');
  let mode = $state('');
  let client = $state('');
  let seed = $state(1);
  let country = $derived(fixedCountry === undefined ? picked : (fixedCountry ?? ''));
  const sample = sampleQuery(() => ({
    ...(list ? { list } : {}),
    ...(country ? { country } : {}),
    ...(mode ? { mode } : {}),
    ...(client ? { client } : {}),
    seed: String(seed),
  }));
  let s = $derived(sample.data);
</script>

<Card>
  <CardHeader class="flex flex-row flex-wrap items-center justify-between gap-2">
    <CardTitle class="text-base">What a member gets</CardTitle>
    <Button variant="outline" size="sm" onclick={() => (seed += 1)}>Try another member</Button>
  </CardHeader>
  <CardContent class="space-y-3 text-sm [overflow-wrap:anywhere]">
    <div class="flex flex-wrap items-center gap-3">
      {#if fixedCountry === undefined}
        <label class="flex max-w-full flex-wrap items-center gap-2" for={`${uid}-country`}>
          <span class="text-muted-foreground">Country</span>
          <select id={`${uid}-country`} bind:value={picked} class={SELECT}>
            <option value="">None</option>
            {#each s?.countries ?? [] as c (c)}
              <option value={c}>{c}</option>
            {/each}
          </select>
        </label>
      {/if}
      <label class="flex max-w-full flex-wrap items-center gap-2" for={`${uid}-mode`}>
        <span class="text-muted-foreground">Mode</span>
        <!-- Shows the mode the sample really used (the default is passed over when it has no SNI here). -->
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
      <label class="flex max-w-full flex-wrap items-center gap-2" for={`${uid}-client`}>
        <span class="text-muted-foreground">App</span>
        <select id={`${uid}-client`} bind:value={client} class={SELECT}>
          <option value="">Other</option>
          {#each (s?.clients ?? []).filter((c) => c !== 'other') as c (c)}
            <option value={c}>{c}</option>
          {/each}
        </select>
      </label>
    </div>

    {#if sample.isPending}
      <Skeleton class="h-24 w-full" />
    {:else if sample.isError}
      <p class="text-destructive">{sniErrorWords(codeOf(sample.error))}</p>
    {:else if s}
      <p class="text-muted-foreground">{sampleLine(s)}</p>
      {#each s.ports as p (`${p.relaySlug}|${p.listenerKey}`)}
        {@const groups = groupNotHanded(p)}
        <section class="space-y-2 rounded-md border p-3" aria-label={portTitle(p)}>
          <p class="font-medium">{portTitle(p)}</p>
          {#if portKeysWords(p.keys)}
            <p
              class={p.keys === 0 ? 'text-amber-700 dark:text-amber-400' : 'text-muted-foreground'}
            >
              {portKeysWords(p.keys)}
            </p>
          {/if}
          {#if skipWords(p.skip)}
            <p class="text-muted-foreground">{skipWords(p.skip)}</p>
          {/if}
          {#each p.endpoints as e (e.edgeId)}
            <div>
              <p>{endpointWords(e)}</p>
              {#if e.names.length > 0}
                <ol class="ms-5 list-decimal font-mono text-xs">
                  {#each e.names as n (n)}<li class="break-words">{n}</li>{/each}
                </ol>
              {/if}
            </div>
          {/each}
          {#if groups.length > 0}
            <div class="space-y-2 border-t pt-2">
              <p class="text-muted-foreground">Not handed to this member</p>
              {#each groups as g (g.reason)}
                <div>
                  <p class="font-medium">{g.label} ({g.names.length})</p>
                  <ul class="space-y-1">
                    {#each g.names as n (n.name)}
                      <li>
                        <span class="font-mono text-xs break-words">{n.name}</span>
                        <span class="text-muted-foreground block">
                          {n.why}
                          {#if g.reason === 'cover_refuses' && onFix}
                            <Button
                              variant="link"
                              size="sm"
                              class="h-auto p-0 align-baseline"
                              onclick={() => onFix(n.name)}
                            >
                              Find a list for it
                            </Button>
                          {/if}
                        </span>
                      </li>
                    {/each}
                  </ul>
                </div>
              {/each}
              {#if moreWords(p.notHandedMore)}
                <p class="text-muted-foreground">{moreWords(p.notHandedMore)}</p>
              {/if}
            </div>
          {/if}
        </section>
      {:else}
        <p class="text-muted-foreground">{noPortsWords(!!list, s.unfrontedPorts)}</p>
      {/each}
      {#each sampleFootnote(s) as line (line)}
        <p class="text-muted-foreground">{line}</p>
      {/each}
    {/if}
  </CardContent>
</Card>
