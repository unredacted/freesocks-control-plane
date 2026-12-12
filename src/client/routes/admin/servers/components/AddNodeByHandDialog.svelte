<script lang="ts">
  /**
   * "Add by hand" (Add a node -> Other ways): one node row on the backend (name,
   * where the backend reaches it, the profile it runs and the transports it
   * serves), sent once through the operations ledger. The node role is the
   * normal way a node arrives (it enrolls the machine, and FCP writes the row,
   * the addresses and the approval); this dialog says so first and is for a
   * machine the role does not run.
   *
   * Before anything is sent it shows the placement check: which mode groups
   * list each chosen transport, and what the backend says about every mode's
   * pool (`POST placements/validate`, counts and names only). Pure logic:
   * ../lib/addNode.ts.
   *
   * Props: open (bindable), slug, tree
   */
  import { tick } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import * as Dialog from '@client/components/ui/dialog';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { createNode, placementCheckQuery } from '@client/lib/serversApi';
  import type { ServerTree } from '../../../../../shared/contracts/servers';
  import { nodeFieldProblems, placementCheck, placementLines } from '../lib/addNode';
  import { runWrite } from '../lib/run';

  interface Props {
    open: boolean;
    slug: string;
    tree: ServerTree;
  }
  let { open = $bindable(false), slug, tree }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  let name = $state('');
  let address = $state('');
  let port = $state('');
  let countryCode = $state('');
  let profileUuid = $state('');
  let transportUuids = $state<string[]>([]);
  let tried = $state(false);
  let busy = $state(false);

  const pools = placementCheckQuery(
    () => slug,
    () => open,
  );
  const profile = $derived(tree.profiles.find((p) => p.profileUuid === profileUuid) ?? null);
  // A new profile pick selects every one of its transports (the usual case).
  let pickedFor = '';
  $effect(() => {
    if (profileUuid === pickedFor) return;
    pickedFor = profileUuid;
    transportUuids = profile ? profile.transports.map((t) => t.transportUuid) : [];
  });
  // A fresh form each time it opens.
  let wasOpen = false;
  $effect(() => {
    if (open && !wasOpen) {
      name = '';
      address = '';
      port = '';
      countryCode = '';
      // The transports start again from the profile (every one of it), even
      // when the profile is the same one as last time: setting the same
      // profile would not re-run the pick below.
      const preset = tree.profiles.length === 1 ? tree.profiles[0]! : null;
      profileUuid = preset?.profileUuid ?? '';
      pickedFor = profileUuid;
      transportUuids = preset ? preset.transports.map((t) => t.transportUuid) : [];
      tried = false;
    }
    wasOpen = open;
  });

  const form = $derived({ name, address, port, countryCode, profileUuid, transportUuids });
  const problems = $derived(
    nodeFieldProblems(
      form,
      tree.nodes.map((n) => n.name),
    ),
  );
  const chosen = $derived(
    (profile?.transports ?? []).filter((t) => transportUuids.includes(t.transportUuid)),
  );
  const lines = $derived(
    placementLines(placementCheck(chosen, tree.modeGroups, pools.data ?? null)),
  );

  function toggle(uuid: string, on: boolean) {
    transportUuids = on
      ? [...new Set([...transportUuids, uuid])]
      : transportUuids.filter((u) => u !== uuid);
  }

  async function submit() {
    tried = true;
    if (busy) return;
    if (Object.keys(problems).length) {
      await tick();
      document
        .getElementById(`${uid}-form`)
        ?.querySelector<HTMLElement>('[aria-invalid="true"],[data-invalid="true"]')
        ?.focus();
      return;
    }
    busy = true;
    try {
      const op = await runWrite(qc, () =>
        createNode(slug, {
          name: name.trim(),
          address: address.trim(),
          ...(port.trim() ? { port: Number(port) } : {}),
          ...(countryCode.trim() ? { countryCode: countryCode.trim().toUpperCase() } : {}),
          configProfileUuid: profileUuid,
          activeInboundUuids: transportUuids,
        }),
      );
      if (op) open = false;
    } finally {
      busy = false;
    }
  }

  const FIELD = 'min-h-11 sm:min-h-9';
</script>

{#snippet problem(field: keyof typeof problems)}
  {#if tried && problems[field]}
    <p role="alert" class="text-destructive text-sm" id={`${uid}-${field}-error`}>
      {problems[field]}
    </p>
  {/if}
{/snippet}

<Dialog.Root bind:open>
  <Dialog.Content class="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
    <Dialog.Header>
      <Dialog.Title>Add a node by hand</Dialog.Title>
      <Dialog.Description>
        Add a record on {tree.instance.name} for a machine you already configured. This won’t install
        software or test the connection.
      </Dialog.Description>
    </Dialog.Header>
    <form
      id={`${uid}-form`}
      class="min-w-0 space-y-4 [overflow-wrap:anywhere]"
      novalidate
      onsubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <div class="space-y-1.5">
        <Label for={`${uid}-name`}>Name</Label>
        <Input
          id={`${uid}-name`}
          aria-invalid={tried && !!problems.name}
          aria-errormessage={`${uid}-name-error`}
          class={FIELD}
          bind:value={name}
          autocomplete="off"
          spellcheck={false}
          aria-describedby={tried && problems.name ? undefined : `${uid}-name-hint`}
        />
        {@render problem('name')}
        {#if !tried || !problems.name}
          <p id={`${uid}-name-hint`} class="text-muted-foreground text-xs">
            Use a unique name for this backend. Only admins see it.
          </p>
        {/if}
      </div>
      <div class="grid grid-cols-[minmax(0,1fr)_6rem] gap-3">
        <div class="space-y-1.5">
          <Label for={`${uid}-address`}>Address</Label>
          <Input
            id={`${uid}-address`}
            aria-invalid={tried && !!problems.address}
            aria-errormessage={`${uid}-address-error`}
            class={FIELD}
            bind:value={address}
            autocomplete="off"
            spellcheck={false}
          />
          {@render problem('address')}
        </div>
        <div class="space-y-1.5">
          <Label for={`${uid}-port`}>Port</Label>
          <Input
            id={`${uid}-port`}
            aria-invalid={tried && !!problems.port}
            aria-errormessage={`${uid}-port-error`}
            class={FIELD}
            bind:value={port}
            inputmode="numeric"
            autocomplete="off"
            placeholder="Default"
          />
          {@render problem('port')}
        </div>
      </div>
      {#if !tried || !problems.address}
        <p class="text-muted-foreground -mt-2 text-xs">
          Enter the address the backend uses to reach this machine.
        </p>
      {/if}
      <div class="space-y-1.5">
        <Label for={`${uid}-country`}>Country code (optional)</Label>
        <Input
          id={`${uid}-country`}
          aria-invalid={tried && !!problems.countryCode}
          aria-errormessage={`${uid}-countryCode-error`}
          class="{FIELD} w-24 uppercase"
          bind:value={countryCode}
          maxlength={2}
          autocomplete="off"
        />
        {@render problem('countryCode')}
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-profile`}>Configuration profile</Label>
        <select
          id={`${uid}-profile`}
          aria-invalid={tried && !!problems.profileUuid}
          aria-errormessage={`${uid}-profileUuid-error`}
          class="bg-background border-input min-h-11 w-full rounded-md border px-3 py-2 text-sm sm:min-h-9"
          bind:value={profileUuid}
        >
          <option value="">Pick a profile</option>
          {#each tree.profiles as p (p.profileUuid)}
            <option value={p.profileUuid}>{p.name}</option>
          {/each}
        </select>
        {@render problem('profileUuid')}
      </div>
      {#if profile}
        <fieldset
          tabindex="-1"
          data-invalid={tried && !!problems.transportUuids}
          aria-describedby={tried && problems.transportUuids
            ? `${uid}-transportUuids-error`
            : undefined}
          class="space-y-1"
        >
          <legend class="text-sm font-medium">Active transports</legend>
          {@render problem('transportUuids')}
          {#each profile.transports as t (t.transportUuid)}
            <label class="flex min-h-11 items-center gap-3 text-sm sm:min-h-8">
              <Checkbox
                checked={transportUuids.includes(t.transportUuid)}
                onCheckedChange={(v) => toggle(t.transportUuid, v === true)}
              />
              <span class="min-w-0 break-all">
                {t.tag}
                <span class="text-muted-foreground">
                  {[t.protocol, t.network, t.port === null ? null : `port ${t.port}`]
                    .filter(Boolean)
                    .join(', ')}
                </span>
              </span>
            </label>
          {/each}
        </fieldset>

        {#if chosen.length > 0}
          <section aria-labelledby={`${uid}-check`} class="rounded-lg border p-3">
            <h3 id={`${uid}-check`} class="text-sm font-medium">Mode groups and pools</h3>
            <p class="text-muted-foreground mt-0.5 text-xs">
              Each selected transport needs a group in a mode pool before members can use it.
            </p>
            {#if pools.isPending}
              <Skeleton class="mt-2 h-12 w-full" />
            {:else}
              <ul class="mt-2 space-y-1 text-sm" aria-label="Placement check">
                {#each lines as l (l.text)}
                  <li class="flex items-start gap-2">
                    {#if l.ok}
                      <CircleCheck
                        class="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                        aria-label="Fine"
                      />
                    {:else}
                      <TriangleAlert
                        class="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400"
                        aria-label="Look at this"
                      />
                    {/if}
                    <span class="min-w-0">{l.text}</span>
                  </li>
                {/each}
              </ul>
              {#if pools.isError}
                <p class="text-muted-foreground mt-2 text-xs">
                  Could not check the mode pools.
                  <Button
                    type="button"
                    variant="outline"
                    disabled={pools.isFetching}
                    onclick={() => void pools.refetch()}
                  >
                    Try again
                  </Button>
                </p>
              {/if}
            {/if}
          </section>
        {/if}
      {/if}

      <Dialog.Footer>
        <Button type="button" variant="outline" class={FIELD} onclick={() => (open = false)}>
          Cancel
        </Button>
        <Button type="submit" class={FIELD} disabled={busy}>Add the node</Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
