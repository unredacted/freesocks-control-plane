<script lang="ts">
  /**
   * A backend's details, opened from its card on Nodes: its status line, its
   * Action needed rows and its Details (setup, encryption, mode groups,
   * recent changes), both open (./BackendStatus.svelte), and its port changes
   * while there are any. Under the title: show only its nodes in the table,
   * and edit its connection under Settings, Backends.
   *
   * Props:
   *   open: boolean (bindable)
   *   instance: the summary row (slug, name, isActive, writable, setUp)
   *   manageOn, observeOn: the two switches
   *   filtered: boolean                  the table shows only this backend
   *   onFilter: (on: boolean) => void
   *   onSetUp: () => void                opens the setup sheet
   */
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import * as Sheet from '@client/components/ui/sheet';
  import { serversPaths } from '../lib/routes';
  import BackendStatus from './BackendStatus.svelte';

  interface Props {
    open: boolean;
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
  }
  let {
    open = $bindable(false),
    instance,
    manageOn,
    observeOn,
    filtered,
    onFilter,
    onSetUp,
  }: Props = $props();
</script>

<Sheet.Root bind:open>
  <Sheet.Content side="right" class="gap-0 overflow-y-auto sm:max-w-2xl">
    <Sheet.Header class="border-b">
      <Sheet.Title>{instance.name}</Sheet.Title>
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
          {filtered ? 'Show every node' : 'Show only its nodes'}
        </Button>
        <Link
          href={serversPaths.backends({ backend: instance.slug })}
          class="text-primary text-xs underline underline-offset-4"
        >
          Edit its connection in Settings
        </Link>
      </Sheet.Description>
    </Sheet.Header>
    {#if open}
      <BackendStatus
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
        expanded
      />
    {/if}
  </Sheet.Content>
</Sheet.Root>
