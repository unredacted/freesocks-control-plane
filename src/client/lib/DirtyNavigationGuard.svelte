<script lang="ts">
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { router } from '@client/stores/router.svelte';

  let {
    dirty,
    saving = false,
    label,
    onDiscard,
  }: {
    dirty: boolean;
    saving?: boolean;
    label: string;
    onDiscard: () => void;
  } = $props();

  let pending = $state<(() => void) | null>(null);
  let blocked = $state(false);
  let stay = $state<HTMLButtonElement | null>(null);
  let focus: HTMLElement | null = null;

  // Local close/replace actions can use the same decision as router navigation.
  export function request(proceed: () => void) {
    if (!dirty && !saving) return proceed();
    if (pending) return;
    focus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    blocked = saving;
    pending = proceed;
  }

  function discard() {
    if (!pending || saving || blocked) return;
    const proceed = pending;
    pending = null;
    focus = null;
    onDiscard();
    proceed();
  }

  $effect(() => {
    if (!dirty && !saving) return;
    const unregister = router.beforeNavigate(request);
    function warn(event: BeforeUnloadEvent) {
      event.preventDefault();
      event.returnValue = true;
    }
    window.addEventListener('beforeunload', warn);
    return () => {
      unregister();
      window.removeEventListener('beforeunload', warn);
    };
  });
  $effect(() => {
    // Never replay a stale destination after an in-flight write settles.
    if (blocked && !saving) pending = null;
  });
</script>

<AlertDialog.Root
  open={!!pending}
  onOpenChange={(open) => {
    if (!open) pending = null;
  }}
>
  <AlertDialog.Content
    class="z-[60] max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] overflow-y-auto"
    onOpenAutoFocus={(e) => {
      e.preventDefault();
      stay?.focus();
    }}
    onCloseAutoFocus={(e) => {
      e.preventDefault();
      focus?.focus({ preventScroll: true });
    }}
  >
    <AlertDialog.Header>
      <AlertDialog.Title>
        {blocked ? 'Save in progress' : 'Discard unsaved changes?'}
      </AlertDialog.Title>
      <AlertDialog.Description>
        {#if blocked}
          Wait for {label} to finish saving before leaving.
        {:else}
          Your changes to <strong>{label}</strong> haven’t been saved. Stay to keep editing, or discard
          them and continue.
        {/if}
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer class="flex-row justify-end">
      <AlertDialog.Cancel bind:ref={stay} class="max-sm:h-11">Stay</AlertDialog.Cancel>
      {#if !blocked}
        <AlertDialog.Action variant="destructive" class="max-sm:h-11" onclick={discard}>
          Discard
        </AlertDialog.Action>
      {/if}
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
