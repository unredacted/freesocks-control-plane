<script lang="ts">
  import Link from '@client/components/Link.svelte';
  import type { TransportIssue } from '../lib/transportEdit';
  import { serversPaths } from '../lib/routes';

  let {
    slug,
    issue,
    inSheet = false,
  }: {
    slug: string;
    issue: TransportIssue;
    inSheet?: boolean;
  } = $props();
</script>

<div
  role="alert"
  class="bg-destructive/5 border-destructive space-y-1 border-s-2 px-3 py-2 text-sm [overflow-wrap:anywhere]"
>
  <p class="m-0 font-medium">{issue.message}</p>
  {#if issue.uncertain}
    <p class="m-0">
      {#if inSheet}
        Check Recent changes below before trying again.
      {:else}
        Before trying again, open <Link
          class="underline underline-offset-4"
          href={serversPaths.nodes({ backend: slug })}
        >
          Nodes
        </Link>
        and choose Details for {slug}. Under Recent changes, select Look again.
      {/if}
    </p>
  {/if}
</div>
