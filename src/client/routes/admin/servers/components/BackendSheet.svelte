<script lang="ts">
  import type { NodeRow } from '../lib/nodesTable';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import * as Sheet from '@client/components/ui/sheet';
  import { serversPaths } from '../lib/routes';
  import BackendStatus from './BackendStatus.svelte';

  interface Props {
    open: boolean;
    problems?: NodeRow[];
    instance: {
      slug: string;
      name: string;
      isActive: boolean;
      writable: boolean;
      setUp: boolean;
    };
    manageOn: boolean;
    observeOn: boolean;
    filtered: boolean;
    onFilter: (on: boolean) => void;
    onSetUp: () => void;
    onRestoreFocus?: () => void;
  }
  let {
    open = $bindable(false),
    instance,
    problems,
    manageOn,
    observeOn,
    filtered,
    onFilter,
    onSetUp,
    onRestoreFocus,
  }: Props = $props();
</script>

<Sheet.Root bind:open>
  <Sheet.Content
    side="right"
    class="touch-44 gap-0 overflow-y-auto sm:max-w-2xl"
    onCloseAutoFocus={(e) => {
      if (onRestoreFocus) {
        e.preventDefault();
        onRestoreFocus();
      }
    }}
  >
    <Sheet.Header class="border-b">
      <Sheet.Title class="pe-10 [overflow-wrap:anywhere]">{instance.name}</Sheet.Title>
      <Sheet.Description class="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button
          size="sm"
          variant="outline"
          class="h-7 text-xs"
          onclick={() => {
            onFilter(!filtered);
            open = false;
          }}
        >
          {filtered ? 'Clear backend filter' : 'Filter to this backend'}
        </Button>
        <Link
          href={serversPaths.backends({ backend: instance.slug })}
          class="text-primary inline-flex items-center text-[13px] underline underline-offset-4"
        >
          Connection settings
        </Link>
      </Sheet.Description>
    </Sheet.Header>
    {#if open}
      <BackendStatus
        {problems}
        slug={instance.slug}
        name={instance.name}
        canWrite={manageOn && instance.writable && instance.setUp}
        {manageOn}
        setUp={instance.setUp}
        active={instance.isActive}
        {observeOn}
        canChangeSetup={manageOn && instance.writable}
        onSetUp={() => {
          open = false;
          onSetUp();
        }}
      />
    {/if}
  </Sheet.Content>
</Sheet.Root>
