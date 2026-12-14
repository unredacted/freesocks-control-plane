<script lang="ts">
  import { tick } from 'svelte';
  import { useAcknowledgments, type Alert } from '../lib/acknowledgments.svelte';

  let { items, compact = false }: { items: Alert[]; compact?: boolean } = $props();
  const prefs = useAcknowledgments();
  const label = $derived(items.length > 1 ? `Acknowledge all ${items.length}` : 'Acknowledge');
  const scope = $derived(
    prefs().temporary ? 'For this visit only.' : 'Only for you in this browser.',
  );

  async function acknowledge(event: MouseEvent & { currentTarget: HTMLButtonElement }) {
    const section = event.currentTarget.closest('section');
    prefs().change(items, true);
    await tick();
    section?.querySelector<HTMLElement>('[data-ack-summary]')?.focus();
  }
</script>

{#if prefs().key && items.length}
  <div class={compact ? '' : 'flex flex-wrap items-center gap-x-3 border-t pt-2'}>
    <button
      type="button"
      class="text-primary focus-visible:ring-ring min-h-8 rounded text-[13px] font-semibold hover:underline focus-visible:ring-2"
      aria-label={`${label}: ${items[0]!.title}${items.length === 1 && items[0]!.detail ? ' · ' + items[0]!.detail : ''}. ${scope} Service is unchanged.`}
      title={compact ? scope + ' Service is unchanged.' : undefined}
      onclick={acknowledge}
    >
      {label}
    </button>
    {#if !compact}<span class="text-muted-foreground text-xs">
        {scope} Service is unchanged.
      </span>{/if}
  </div>
{/if}
