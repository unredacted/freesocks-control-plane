<script lang="ts">
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import { countryName } from '@client/lib/countries';
  import { countryColumns } from './countryColumns';

  let {
    codes,
    selected,
    onPick,
  }: {
    codes: readonly string[];
    selected?: string;
    onPick: (code: string) => void;
  } = $props();
  const page = $derived(countryColumns(codes, selected));
</script>

{#if page.previous || page.next}
  <div class="flex flex-wrap items-center gap-2 text-sm">
    <label class="flex min-w-0 items-center gap-2">
      Jump to
      <select
        class="border-input bg-card h-9 min-w-0 max-w-60 rounded-md border px-2"
        aria-label="Jump to country"
        value={selected}
        onchange={(e) => onPick(e.currentTarget.value)}
      >
        {#each codes as code (code)}
          <option value={code}>{countryName(code, 'en') || code} ({code})</option>
        {/each}
      </select>
    </label>
    <span class="text-muted-foreground ms-auto tabular-nums" aria-live="polite">
      Countries {page.start + 1}–{page.start + page.visible.length} of {codes.length}
    </span>
    <Button
      variant="outline"
      size="icon"
      aria-label="Previous countries"
      disabled={!page.previous}
      onclick={() => page.previous && onPick(page.previous)}
    >
      <ChevronLeft class="size-4" />
    </Button>
    <Button
      variant="outline"
      size="icon"
      aria-label="Next countries"
      disabled={!page.next}
      onclick={() => page.next && onPick(page.next)}
    >
      <ChevronRight class="size-4" />
    </Button>
  </div>
{/if}
