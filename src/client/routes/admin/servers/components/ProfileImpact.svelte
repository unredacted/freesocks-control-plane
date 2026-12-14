<script lang="ts">
  import type { ProfilePatchPreview } from '@shared/contracts/servers';
  let { preview }: { preview: ProfilePatchPreview } = $props();
  const nodes = $derived(preview.restartsNodes);
</script>

<section
  class="bg-warning-soft/50 rounded-lg border border-warning/30 px-3 py-2 text-sm [overflow-wrap:anywhere]"
  aria-label="Profile impact"
>
  <strong>
    {preview.profileName} · {nodes.length}
    {nodes.length === 1 ? 'node restarts' : 'nodes restart'}
  </strong>
  {#if nodes.length}
    <p class="m-0">Members on these nodes will briefly lose their connections.</p>
    <ul class="m-0 mt-1 list-inside list-disc p-0 font-mono text-[13px]">
      {#each nodes as name}<li>{name}</li>{/each}
    </ul>
  {/if}
  {#if preview.affectedRelays.length}
    <p class="m-0 mt-1">
      Also affected · {preview.affectedRelays.map((r) => r.relaySlug).join(', ')}
    </p>
  {/if}
</section>
