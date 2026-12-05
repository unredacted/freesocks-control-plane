<script lang="ts">
  /**
   * "Find a list for it" and "Move to another list" (docs/edges.md "Moving a
   * name to another list"). For one SNI, FCP first tests it against every
   * list's cover site and offers the lists that pass. Any list can also be
   * picked by hand. A move keeps the country marks, checks the SNI against
   * the new list's cover site before it is used there, and drains it here.
   *
   * Props: open (bindable), slug (the list it is on), names (the SNIs to move),
   * onMoved (after a move).
   * Wording lives in ./lib/listWords.ts (pure, unit-tested).
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { familiesQuery, findListFor, invalidateSni, moveNames } from '@client/lib/sniApi';
  import type { SniFindList } from '../../../../../shared/contracts/sni';
  import { DIALOG_FIT, STICKY_FOOTER } from '../lib/dialogLayout';
  import StatusDot from '../simple/StatusDot.svelte';
  import { MOVE_WORDS, findListLines, findListSummary, movedWords } from './lib/listWords';
  import { sniErrorWords } from './lib/words';

  let {
    open = $bindable(false),
    slug,
    names,
    onMoved,
  }: { open: boolean; slug: string; names: string[]; onMoved?: () => void } = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const families = familiesQuery();
  let others = $derived((families.data?.families ?? []).filter((f) => f.slug !== slug));

  let found = $state<SniFindList | null>(null);
  let error = $state<string | null>(null);
  let finding = $state(false);
  let busy = $state(false);
  let to = $state('');
  // Bumped by every test and by closing: an older answer is dropped.
  let request = 0;

  async function find() {
    const name = names[0];
    if (!name) return;
    const mine = ++request;
    found = null;
    error = null;
    finding = true;
    try {
      const r = await findListFor(name);
      if (mine === request) found = r;
    } catch (e) {
      if (mine === request) error = sniErrorWords(codeOf(e));
    } finally {
      if (mine === request) finding = false;
    }
  }
  $effect(() => {
    if (!open) {
      request++;
      return;
    }
    to = '';
    found = null;
    error = null;
    // One SNI: test it everywhere at once. Several: pick a list by hand.
    if (names.length === 1) void find();
  });

  async function move(target: string) {
    if (!target) return;
    busy = true;
    try {
      const r = await moveNames(slug, names, target);
      open = false;
      toast.success(movedWords(r));
      onMoved?.();
    } catch (e) {
      error = sniErrorWords(codeOf(e));
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }
</script>

<Dialog.Root bind:open>
  <Dialog.Content class={`${DIALOG_FIT} sm:max-w-lg`}>
    <Dialog.Header>
      <Dialog.Title>{MOVE_WORDS.title(names.length)}</Dialog.Title>
      <Dialog.Description>{MOVE_WORDS.what}</Dialog.Description>
    </Dialog.Header>
    <div class="space-y-3 text-sm">
      {#if names.length === 1}
        <p class="font-mono break-words">{names[0]}</p>
        {#if finding}
          <p class="text-muted-foreground">{MOVE_WORDS.testing}</p>
          <Skeleton class="h-16 w-full" />
        {:else if found}
          <p>{findListSummary(found)}</p>
          <ul class="divide-y" aria-label="SNI lists">
            {#each findListLines(found) as l (l.slug)}
              <li class="flex items-start gap-3 py-2">
                <StatusDot dot={l.ok ? 'green' : 'grey'} />
                <div class="min-w-0 flex-1">
                  <p class="font-medium">
                    {l.label}{l.holds ? ` (${MOVE_WORDS.here})` : ''}
                  </p>
                  <p class="text-muted-foreground">{l.text}</p>
                </div>
                {#if l.ok && !l.holds}
                  <Button size="sm" disabled={busy} onclick={() => move(l.slug)}>
                    {MOVE_WORDS.moveHere}
                  </Button>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      {/if}
      {#if error}<p class="text-destructive">{error}</p>{/if}
      <div class="space-y-1 border-t pt-3">
        <label class="flex flex-wrap items-center gap-2" for={`${uid}-to`}>
          <span class="text-muted-foreground">{MOVE_WORDS.pick}</span>
          <select
            id={`${uid}-to`}
            bind:value={to}
            class="border-input bg-background h-11 max-w-full rounded-md border px-2 sm:h-9"
          >
            <option value="" disabled>{MOVE_WORDS.pickNone}</option>
            {#each others as f (f.slug)}
              <option value={f.slug}>{f.label}</option>
            {/each}
          </select>
        </label>
        <p class="text-muted-foreground">{MOVE_WORDS.after}</p>
      </div>
    </div>
    <Dialog.Footer class={STICKY_FOOTER}>
      <Button variant="outline" onclick={() => (open = false)}>Cancel</Button>
      <Button disabled={busy || !to} onclick={() => move(to)}>{MOVE_WORDS.move}</Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
