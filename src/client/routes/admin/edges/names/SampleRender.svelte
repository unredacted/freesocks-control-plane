<script lang="ts">
  /**
   * "What a member gets" on top of the SNIs page: FCP picks the names for one
   * sample member of the chosen country through the same assignment a real
   * subscription uses, and shows per port the addresses it is given (the one
   * tried first leads) with their names in order, then the names it was not
   * handed with the reason. "Try another member" picks a new sample (the
   * exact order differs per member). Data: `GET sni/sample`. A server without
   * that route shows nothing here.
   *
   * Props:
   *   country   the country bar's choice (`*` for Everywhere)
   */
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Shuffle from '@lucide/svelte/icons/shuffle';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { transportName } from '@client/lib/transportName';
  import { sampleQuery } from '@client/lib/sniPageApi';
  import {
    SAMPLE_REASON_WORDS,
    SAMPLE_SKIP_WORDS,
    endpointWords,
    whereWords,
  } from './lib/sniPageWords';

  let { country }: { country: string } = $props();

  const newSeed = () => Math.random().toString(36).slice(2, 10);
  let seed = $state(newSeed());
  const sample = sampleQuery(() => ({ country, seed }));
  let missing = $derived(
    sample.error instanceof ApiCallError && [404, 405].includes(sample.error.status),
  );
</script>

{#if !missing}
  <section class="mb-6 rounded-lg border p-3 text-sm" aria-labelledby="sample-title">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 id="sample-title" class="font-semibold">
        What a member gets <span class="text-muted-foreground font-normal">
          {whereWords(country)}
        </span>
      </h2>
      <Button
        variant="ghost"
        size="sm"
        disabled={sample.isFetching}
        onclick={() => (seed = newSeed())}
      >
        <Shuffle class="size-4" aria-hidden="true" />
        Try another member
      </Button>
    </div>
    {#if sample.isPending}
      <Skeleton class="mt-2 h-10 w-full" />
    {:else if sample.isError}
      <p class="text-muted-foreground mt-1">The sample could not be worked out just now.</p>
    {:else if sample.data.ports.length === 0}
      <p class="text-muted-foreground mt-1">No port hands out SNIs yet.</p>
    {:else}
      <ul class="mt-2 space-y-2" aria-label="Ports">
        {#each sample.data.ports as p (`${p.relaySlug}:${p.listenerKey}`)}
          <li class="rounded-md border p-2">
            <p class="text-muted-foreground text-xs">
              {transportName(p.transportTag ?? p.listenerKey)} on {p.relayLabel ??
                p.relaySlug}{p.list ? ` · ${p.list.label}` : ''}
            </p>
            {#if p.skip}
              <p class="mt-1">{SAMPLE_SKIP_WORDS[p.skip]}</p>
            {:else}
              {#each p.endpoints as e (e.edgeId)}
                <div class="mt-1">
                  <p class="text-muted-foreground text-xs">{endpointWords(e)}</p>
                  {#if e.front}
                    <p class="font-mono">{e.front}</p>
                  {:else if e.names.length > 0}
                    <ol class="flex flex-wrap gap-x-4 gap-y-1" aria-label="Its SNIs, in order">
                      {#each e.names as name, i (name)}
                        <li class="font-mono">
                          <span class="text-muted-foreground me-1 text-xs tabular-nums">
                            {i + 1}
                          </span>{name}
                        </li>
                      {/each}
                    </ol>
                  {:else}
                    <p>No SNI.</p>
                  {/if}
                </div>
              {/each}
            {/if}
            {#if p.notHanded.length > 0}
              <Collapsible.Root class="mt-1">
                <Collapsible.Trigger
                  class="group text-muted-foreground hover:text-foreground flex min-h-9 items-center gap-1 text-xs sm:min-h-0"
                >
                  <ChevronRight
                    class="size-3.5 transition-transform group-data-[state=open]:rotate-90"
                    aria-hidden="true"
                  />
                  Not handed ({p.notHanded.length + p.notHandedMore})
                </Collapsible.Trigger>
                <Collapsible.Content>
                  <ul class="mt-1 space-y-0.5 text-xs">
                    {#each p.notHanded as n (n.name)}
                      <li>
                        <span class="font-mono">{n.name}</span>
                        <span class="text-muted-foreground">: {SAMPLE_REASON_WORDS[n.reason]}</span>
                      </li>
                    {/each}
                    {#if p.notHandedMore > 0}
                      <li class="text-muted-foreground">and {p.notHandedMore} more</li>
                    {/if}
                  </ul>
                </Collapsible.Content>
              </Collapsible.Root>
            {/if}
          </li>
        {/each}
      </ul>
      {#if sample.data.truncated}
        <p class="text-muted-foreground mt-2 text-xs">More ports than one sample reads.</p>
      {/if}
    {/if}
  </section>
{/if}
