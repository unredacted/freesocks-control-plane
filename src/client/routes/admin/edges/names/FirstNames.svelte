<script lang="ts">
  import ClipboardPaste from '@lucide/svelte/icons/clipboard-paste';
  import Search from '@lucide/svelte/icons/search';
  import { Button } from '@client/components/ui/button';
  import { Label } from '@client/components/ui/label';
  import { setSearchParams } from '@client/lib/urlState.svelte';

  let {
    lists,
    onPaste,
  }: {
    lists: readonly { slug: string; label: string; cover: string }[];
    onPaste: (slug: string) => void;
  } = $props();
  const uid = $props.id();
  let slug = $state('');
  const chosen = $derived(lists.find((l) => l.slug === slug) ?? lists[0]);
</script>

{#if chosen}
  <section class="bg-card space-y-3 rounded-xl border p-4 text-sm [overflow-wrap:anywhere] sm:p-5">
    <div>
      <h2 class="font-display text-base font-bold">Add the first SNIs</h2>
      {#if lists.length > 1}
        <Label for={uid} class="mt-3 mb-1">SNI list and cover site</Label>
        <select
          id={uid}
          class="border-input bg-background min-h-11 w-full max-w-md rounded-md border px-2 sm:min-h-9"
          value={chosen.slug}
          onchange={(e) => (slug = e.currentTarget.value)}
        >
          {#each lists as l (l.slug)}<option value={l.slug}>{l.label} · {l.cover}</option>{/each}
        </select>
      {:else}
        <p class="text-muted-foreground mt-1">{chosen.label} · {chosen.cover}</p>
      {/if}
    </div>
    <p>
      Paste known hostnames or search the cover site and review the results. Each name must pass its
      checks before members can use it.
    </p>
    <div class="flex flex-wrap gap-2 max-sm:[&_button]:min-h-11">
      <Button size="sm" onclick={() => onPaste(chosen.slug)}><ClipboardPaste /> Paste SNIs</Button>
      <Button
        size="sm"
        variant="outline"
        onclick={() => setSearchParams({ find: '1', list: chosen.slug, network: null })}
      >
        <Search /> Find SNIs
      </Button>
    </div>
  </section>
{/if}
