<script lang="ts">
  // Opening a completion link or skipping address setup must never write.
  import { useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import Info from '@lucide/svelte/icons/info';
  import Link from '@client/components/Link.svelte';
  import { buttonVariants } from '@client/components/ui/button';
  import { adminModeFullName } from '@client/lib/connectionModeCopy';
  import { apiErrorMessage } from '@client/lib/errors';
  import { adminConnectionModesQuery, queryKeys } from '@client/lib/queries';
  import { pickServedDefault } from '@client/lib/serversApi';
  import { doneWords } from './setupModel';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS } from './setupWords';

  interface Props {
    outline: boolean;
    onOverview: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    outline,
    onOverview,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const W = SETUP_WORDS.done;
  const qc = useQueryClient();
  const catalog = adminConnectionModesQuery();
  let result = $state<Awaited<ReturnType<typeof pickServedDefault>> | null>(null);
  let failed = $state<string | null>(null);
  let busy = $state(false);
  async function applyDefault() {
    if (busy || outline || result) return;
    busy = true;
    failed = null;
    try {
      result = await pickServedDefault();
      void qc.invalidateQueries({ queryKey: queryKeys.adminConnectionModes });
      void qc.invalidateQueries({ queryKey: queryKeys.config });
    } catch (e) {
      failed = apiErrorMessage(e);
    } finally {
      busy = false;
    }
  }
  const modeName = $derived.by(() => {
    const m = catalog.data?.modes.find((x) => x.id === result?.defaultMode);
    return m ? adminModeFullName(m, catalog.data?.families ?? []) : null;
  });
  $effect(() => {
    const review = !outline && !result;
    head = outline
      ? { heading: 'Outline connected', description: 'This backend needs no further setup.' }
      : review
        ? {
            heading: 'Review the default mode',
            description: 'This affects new members across FCP.',
          }
        : { heading: W.heading, description: W.description };
    footer = review
      ? {
          ...EMPTY_FOOTER,
          back: { label: 'Skip', run: onOverview },
          primary: { label: 'Apply default', run: () => void applyDefault(), busy },
        }
      : { ...EMPTY_FOOTER, primary: { label: W.overview, run: onOverview } };
  });
</script>

{#if !outline}
  <div class="space-y-4">
    {#if result}
      <p class="flex items-start gap-2 text-sm" role="status">
        {#if result.served}
          <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
        {:else}
          <Info class="text-muted-foreground mt-0.5 size-4 shrink-0" aria-hidden="true" />
        {/if}
        {doneWords(result, modeName)}
      </p>
    {:else}
      <div class="bg-popover space-y-2 rounded-xl border p-4">
        <b>Use the first available mode</b>
        <p>
          FCP keeps the current default if a node serves it. Otherwise it picks the first available
          mode in catalog order that a node serves.
        </p>
        <p class="text-muted-foreground">
          If no node serves a mode yet, the default stays the same.
        </p>
      </div>
      {#if failed}<p role="alert" class="text-destructive">{failed}</p>{/if}
    {/if}
    <Link href="/admin/connection-modes" class={buttonVariants({ variant: 'outline', size: 'sm' })}>
      {W.modes}
    </Link>
  </div>
{/if}
