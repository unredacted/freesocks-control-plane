<script lang="ts">
  let { saving, error }: { saving: boolean; error?: string } = $props();
</script>

{#if error}
  <span role="alert" class="text-destructive block text-xs">Save failed. {error}</span>
{:else}
  <span role="status" class="text-muted-foreground block text-xs">
    {saving ? 'Saving…' : 'Saves automatically'}
  </span>
{/if}
