<script lang="ts">
  /**
   * Mark an account qualified, or remove its qualification, with the checklist
   * in words. Qualification is the operator's statement that edges from this
   * account carry real sessions; FCP cannot verify it on its own.
   *
   * Props:
   *   open: boolean (bindable)
   *   account: { id, name, qualified } | null
   *   tested: boolean                    the last credential test passed
   *   onQualify(id, qualified): Promise  (useAccountActions().qualify)
   */
  import ConfirmDialog from '../components/ConfirmDialog.svelte';

  interface Props {
    open: boolean;
    account: { id: string; name: string; qualified: boolean } | null;
    tested: boolean;
    onQualify: (id: string, qualified: boolean) => Promise<void>;
  }
  let { open = $bindable(false), account, tested, onQualify }: Props = $props();

  const removing = $derived(account?.qualified === true);
  const CHECKLIST = [
    'The credential test passed with the credentials stored now.',
    'A test address was made in this account and became healthy.',
    'A real app session through that address connected and survived sitting idle.',
    'The live view of the address shows the transports, node and IP addresses you expect.',
  ];
</script>

<ConfirmDialog
  bind:open
  title={removing
    ? `Remove the trust of "${account?.name ?? ''}"?`
    : `Trust "${account?.name ?? ''}" without a tested address?`}
  body={removing
    ? 'No new address or replacement is made here until it is trusted again. Addresses in use stay as they are.'
    : 'An account is normally trusted when a real session first confirms one of its addresses. This override trusts it on your word. Every new address still needs its own test. Confirm each point first.'}
  confirmLabel={removing ? 'Remove trust' : 'Trust this account'}
  danger={removing}
  onConfirm={() => (account ? onQualify(account.id, !account.qualified) : undefined)}
>
  {#if !removing}
    <ul class="list-disc space-y-1 ps-5">
      {#each CHECKLIST as item (item)}<li>{item}</li>{/each}
    </ul>
    {#if !tested}
      <p class="mt-2 text-amber-700 dark:text-amber-300">
        The credentials of this account have not passed a test yet. Run Test credentials first.
      </p>
    {/if}
    <p class="mt-2 text-muted-foreground">
      Changing the credentials, settings or template in use clears the trust. Replacing credentials
      keeps it.
    </p>
  {/if}
</ConfirmDialog>
