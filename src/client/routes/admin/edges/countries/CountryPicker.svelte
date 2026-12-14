<script lang="ts">
  import { countryName } from '@client/lib/countries';
  let {
    codes,
    selected,
    onPick,
  }: { codes: string[]; selected: string; onPick: (code: string) => void } = $props();
</script>

{#if codes.length > 5}
  <select
    class="border-input bg-card h-11 w-full rounded-lg border px-3 text-sm"
    aria-label="Country for address results"
    value={selected}
    onchange={(event) => onPick(event.currentTarget.value)}
  >
    {#each codes as code (code)}<option value={code}>
        {countryName(code, 'en') || code} ({code})
      </option>{/each}
  </select>
{:else}
  <div class="flex flex-wrap gap-1" role="group" aria-label="Country for address results">
    {#each codes as code (code)}
      <button
        type="button"
        aria-pressed={selected === code}
        class="bg-muted aria-pressed:bg-primary/15 aria-pressed:text-primary min-h-11 max-w-full rounded-lg px-2.5 text-[13px] font-semibold [overflow-wrap:anywhere] hover:underline aria-pressed:underline underline-offset-4"
        onclick={() => onPick(code)}
      >
        {countryName(code, 'en') || code}
      </button>
    {/each}
  </div>
{/if}
