<script lang="ts">
  /**
   * One backend's mode groups on its row of Settings -> Backends: the same card
   * as on Nodes (ModeGroupsCard: add, change, remove), read from the backend's
   * cached tree. Changes need "Changes from here" on and a backend that is set
   * up; until the backend was read once, it says how to get there.
   *
   * Props: slug (the backend server's slug)
   */
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { serverSummaryQuery, serverTreeQuery } from '@client/lib/serversApi';
  import { edgesPaths } from '../../edges/lib/routes';
  import ModeGroupsCard from './ModeGroupsCard.svelte';

  let { slug }: { slug: string } = $props();

  const summary = serverSummaryQuery();
  const instance = $derived(summary.data?.instances.find((i) => i.slug === slug) ?? null);
  const tree = serverTreeQuery(() => (instance?.observable ? slug : null));
  const canWrite = $derived(
    !!summary.data?.config['manage.enabled'] && !!instance?.writable && !!instance?.setUp,
  );
</script>

{#if instance?.observable}
  {#if tree.isPending}
    <Skeleton class="h-16" />
  {:else if tree.isError}
    <p class="text-muted-foreground text-sm">
      Could not read mode groups. <button
        type="button"
        class="min-h-11 underline"
        onclick={() => tree.refetch()}
      >
        Retry
      </button>
    </p>
  {:else if tree.data && !tree.data.state.observedAt && tree.data.modeGroups.length === 0}
    <p class="text-muted-foreground text-sm">
      Its mode groups show once the backend has been read.
      <Link
        href={edgesPaths.settings({ field: 'manage.observe' })}
        class="underline underline-offset-2"
      >
        Read backends every ten minutes
      </Link>
      is in Settings, Everyday.
    </p>
  {:else if tree.data}
    {#if !canWrite}
      <p class="text-muted-foreground text-sm">
        Read only. {#if !summary.data?.config['manage.enabled']}<Link
            class="text-primary underline"
            href={edgesPaths.settings({ field: 'manage.enabled' })}
          >
            Review backend permissions
          </Link>{:else if !instance.writable}This backend does not allow changes.{:else}Finish
          setup in Nodes to edit groups.{/if}
      </p>
    {/if}
    <ModeGroupsCard {slug} tree={tree.data} {canWrite} />
  {/if}
{:else if summary.isPending}
  <Skeleton class="h-16" />
{:else if summary.isError}
  <p role="alert" class="text-sm">
    Could not load backend details. <button
      type="button"
      class="underline min-h-11"
      onclick={() => summary.refetch()}
    >
      Retry
    </button>
  </p>
{:else}
  <p class="text-muted-foreground text-sm">
    Mode groups are unavailable. Test the backend connection in Edit.
  </p>
{/if}
