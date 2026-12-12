<script lang="ts">
  /**
   * "Add SNIs" from the SNIs tab's header or one SNI list's page: pick a list,
   * paste hostnames (one per line). Each is checked against that list's cover
   * site before it can be used (`POST sni/families/{slug}/names`). With no
   * list yet, it points to SNI lists, where lists are made.
   *
   * Props:
   *   open (bindable)
   *   lists     every list ({ slug, label, cover })
   *   listsHref the SNI lists view
   *   preset?   the list picked when it opens (a list's own page)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Label } from '@client/components/ui/label';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { importNames, invalidateSni } from '@client/lib/sniApi';
  import { DIALOG_FIT, STICKY_FOOTER } from '../lib/dialogLayout';
  import { importWords, sniErrorWords } from './lib/words';

  interface Props {
    open: boolean;
    lists: readonly { slug: string; label: string; cover: string }[];
    listsHref: string;
    preset?: string | null;
  }
  let { open = $bindable(), lists, listsHref, preset = null }: Props = $props();
  const uid = $props.id();
  const qc = useQueryClient();

  let slug = $state('');
  let text = $state('');
  let busy = $state(false);
  let error = $state('');
  // On opening: the preset list (a list's own page), else the one picked before.
  let wasOpen = false;
  $effect(() => {
    if (open && !wasOpen) error = '';
    if (open && !wasOpen && preset && lists.some((l) => l.slug === preset)) slug = preset;
    else if (open && !lists.some((l) => l.slug === slug)) slug = lists[0]?.slug ?? '';
    wasOpen = open;
  });
  let chosen = $derived(lists.find((l) => l.slug === slug) ?? null);

  async function add() {
    if (busy || !chosen || text.trim() === '') return;
    error = '';
    busy = true;
    try {
      const r = await importNames(slug, text);
      const [head, ...rest] = importWords(r);
      toast.success(head ?? 'Added.', rest.length ? { description: rest.join(' ') } : undefined);
      text = '';
      open = false;
    } catch (e) {
      error = sniErrorWords(e instanceof ApiCallError ? e.payload.error.code : null);
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }
</script>

<Dialog.Root bind:open>
  <Dialog.Content class={`${DIALOG_FIT} sm:max-w-lg max-sm:[&_button]:min-h-11`}>
    <Dialog.Header>
      <Dialog.Title>Add SNIs</Dialog.Title>
      <Dialog.Description>
        Paste hostnames for one list. All transports using it share the names that pass its checks.
      </Dialog.Description>
    </Dialog.Header>
    {#if lists.length === 0}
      <p class="text-sm">
        There is no SNI list yet. Add one under
        <Link href={listsHref} class="text-primary underline underline-offset-4">SNI lists</Link>.
      </p>
    {:else}
      <form
        class="space-y-3 text-sm min-w-0"
        onsubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <div class="space-y-1">
          <Label for={`${uid}-list`}>List</Label>
          <select
            id={`${uid}-list`}
            bind:value={slug}
            disabled={busy}
            class="border-border bg-background min-h-9 max-sm:min-h-11 w-full rounded-md border px-2 py-1.5"
          >
            {#each lists as l (l.slug)}
              <option value={l.slug}>{l.label} ({l.cover})</option>
            {/each}
          </select>
        </div>
        <div class="space-y-1">
          <Label for={`${uid}-names`}>One hostname per line</Label>
          <textarea
            id={`${uid}-names`}
            bind:value={text}
            disabled={busy}
            rows="6"
            spellcheck="false"
            autocapitalize="off"
            class="border-input focus-visible:ring-ring/50 w-full rounded-md border bg-transparent px-3 py-2 font-mono outline-none focus-visible:ring-3"
          ></textarea>
          {#if chosen}
            <p class="text-muted-foreground">Checked against {chosen.cover}.</p>
          {/if}
        </div>
        {#if error}<p role="alert" class="text-destructive">{error}</p>{/if}
      </form>
    {/if}
    <Dialog.Footer class={STICKY_FOOTER}>
      <Button variant="outline" onclick={() => (open = false)}>Cancel</Button>
      {#if lists.length > 0}
        <Button disabled={busy || !chosen || text.trim() === ''} onclick={add}>
          {busy ? 'Adding…' : 'Add'}
        </Button>
      {/if}
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
