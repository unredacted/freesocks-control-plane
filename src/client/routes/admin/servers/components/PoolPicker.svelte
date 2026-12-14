<script lang="ts">
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import Search from '@lucide/svelte/icons/search';
  import { Button } from '@client/components/ui/button';
  import { groupChoices, togglePoolGroup, type GroupIndex, type poolEdit } from '../lib/modePools';
  import { serversPaths } from '../lib/routes';
  import PoolLocation from './PoolLocation.svelte';

  interface Props {
    name: string;
    index: GroupIndex;
    text: string;
    edit: ReturnType<typeof poolEdit>;
    update: (text: string) => void;
    search?: string;
    manual?: boolean;
    pending: boolean;
  }
  let {
    name,
    index,
    text,
    edit,
    update,
    search = $bindable(''),
    manual = $bindable(false),
    pending,
  }: Props = $props();
  const choices = $derived(groupChoices(index, search));
  const matches = $derived(choices.reduce((n, b) => n + b.groups.length, 0));
  let filter = $state<HTMLInputElement>();
</script>

<div class="bg-card divide-y rounded-xl border">
  {#if index.size}
    <div class="space-y-2 p-4">
      <div class="flex items-center justify-between gap-2">
        <label for="pool-search" class="font-semibold">Choose groups</label>
        <span class="text-muted-foreground text-[13px]" role="status">
          {matches}
          {matches === 1 ? 'match' : 'matches'}
        </span>
      </div>
      <div class="relative">
        <Search
          class="text-muted-foreground pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2"
          aria-hidden="true"
        />
        <input
          type="search"
          id="pool-search"
          bind:this={filter}
          bind:value={search}
          class="border-input bg-background focus-visible:ring-ring/50 h-10 w-full rounded-lg border pe-3 ps-9 text-base outline-none focus-visible:ring-3 sm:text-sm"
          placeholder="Group, backend or node"
        />
      </div>
    </div>
    <div class="divide-y" class:overflow-y-auto={matches > 5} class:max-h-96={matches > 5}>
      {#each choices as backend (backend.slug)}
        <section aria-label={backend.name}>
          <h3 class="bg-muted/50 px-4 py-1.5">
            <a
              class="text-primary inline-flex items-center gap-1.5 text-[13px] font-semibold hover:underline"
              href={serversPaths.backends({ backend: backend.slug })}
              target="_blank"
              rel="noopener"
            >
              {backend.name}<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
              <span class="sr-only"> (opens in a new tab)</span>
            </a>
          </h3>
          <ul class="divide-y">
            {#each backend.groups as g (g.uuid)}
              {@const checked = edit.uuids.includes(g.uuid)}
              <li class={checked ? 'bg-primary/5' : ''}>
                <div class="flex flex-wrap items-center gap-x-3 px-4 py-1.5">
                  <label
                    class="flex min-h-11 min-w-0 flex-1 cursor-pointer items-center gap-2.5 font-medium sm:basis-32"
                  >
                    <input
                      type="checkbox"
                      class="accent-primary size-4 shrink-0"
                      {checked}
                      onchange={() => update(togglePoolGroup(text, g.uuid, index))}
                    />
                    {g.name}
                    <span class="sr-only"> on {backend.name}</span>
                  </label>
                  <div class="min-w-0 max-sm:w-full max-sm:ps-6">
                    <PoolLocation group={g} backend={false} />
                  </div>
                </div>
              </li>
            {/each}
          </ul>
        </section>
      {:else}
        <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
          <span role="status">No matching groups</span>
          <Button
            size="sm"
            variant="outline"
            onclick={() => {
              search = '';
              filter?.focus();
            }}
          >
            Clear search
          </Button>
        </div>
      {/each}
    </div>
  {:else if !pending}
    <p class="text-muted-foreground px-4 py-3">
      No named groups to choose from. You can still enter IDs manually.
    </p>
  {/if}
  <details bind:open={manual} class="group">
    <summary
      class="flex min-h-12 cursor-pointer list-none items-center justify-between gap-2 px-4 py-2 font-semibold"
    >
      Enter group IDs manually
      <ChevronRight
        class="text-muted-foreground size-4 shrink-0 group-open:rotate-90"
        aria-hidden="true"
      />
    </summary>
    <div class="space-y-2 px-4 pb-4">
      <p id="pool-help" class="text-muted-foreground text-[13px]">
        Enter the entire list, including any groups you want to keep. Use a new line or comma
        between UUIDs. A blank list leaves the pool unchanged.
      </p>
      <textarea
        rows="3"
        aria-label={'Mode group pool for ' + name}
        aria-invalid={edit.invalid}
        aria-describedby="pool-help"
        class="border-input bg-background focus-visible:ring-ring/50 block max-h-64 w-full field-sizing-content min-h-24 min-w-0 rounded-lg border px-3 py-2 font-mono text-base outline-none focus-visible:ring-3 md:text-sm"
        placeholder="One group UUID per line"
        spellcheck="false"
        autocomplete="off"
        value={text}
        oninput={(e) => update(e.currentTarget.value)}></textarea>
    </div>
  </details>
</div>
