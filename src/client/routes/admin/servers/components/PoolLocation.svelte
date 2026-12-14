<script lang="ts">
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import { joinSearch } from '../lib/nodeSections';
  import type { GroupRef } from '../lib/modePools';
  import { serversPaths } from '../lib/routes';

  let { group, backend = true }: { group: GroupRef; backend?: boolean } = $props();
</script>

<div class="flex flex-wrap items-center gap-x-2 text-[13px]">
  {#if backend}
    <a
      class="text-primary inline-flex items-center gap-1 hover:underline"
      href={serversPaths.backends({ backend: group.backendSlug })}
      target="_blank"
      rel="noopener"
    >
      {group.backendName}<ExternalLink class="size-3 shrink-0" aria-hidden="true" /><span
        class="sr-only"
      >
        (opens in a new tab)
      </span>
    </a>
  {/if}
  {#each group.nodes as node (node.uuid)}
    <a
      class="text-primary inline-flex min-w-0 flex-wrap items-center gap-1 hover:underline"
      target="_blank"
      rel="noopener"
      href={joinSearch(
        serversPaths.node(node.uuid, { backend: group.backendSlug }),
        'tab=transports',
      )}
    >
      {node.name}{node.country ? ' · ' + node.country : ''}
      <ExternalLink class="size-3 shrink-0" aria-hidden="true" /><span class="sr-only">
        transports (opens in a new tab)
      </span>
    </a>
    {#if node.transports > 1 || node.twin}
      <span class="text-muted-foreground">
        {node.transports}
        {node.transports === 1 ? 'transport' : 'transports'}{node.twin ? ' · Encrypted twin' : ''}
      </span>
    {/if}
  {:else}
    <span class={group.withoutTransport ? 'text-warning' : 'text-muted-foreground'}>
      {group.withoutTransport ? 'No transport' : 'No node reported'}
    </span>
  {/each}
</div>
