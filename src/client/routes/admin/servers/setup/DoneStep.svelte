<script lang="ts">
  /**
   * Set up FCP, Done: the default mode becomes the first mode a node serves
   * (`POST connection-modes/served-default`, never one whose pool is empty or
   * unread), once, as the step opens. Then links to the Overview and to
   * Connection modes.
   *
   * Props:
   *   onOverview: () => void
   *   footer, head        (bindable, out)
   */
  import { untrack } from 'svelte';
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
    onOverview: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    onOverview,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const W = SETUP_WORDS.done;
  const qc = useQueryClient();
  const catalog = adminConnectionModesQuery();
  let result = $state<{ defaultMode: string; changed: boolean; served: boolean } | null>(null);
  let failed = $state<string | null>(null);

  $effect(() => {
    untrack(() => {
      pickServedDefault()
        .then((r) => {
          result = r;
          void qc.invalidateQueries({ queryKey: queryKeys.adminConnectionModes });
          void qc.invalidateQueries({ queryKey: queryKeys.config });
        })
        .catch((e) => (failed = apiErrorMessage(e)));
    });
  });

  const modeName = $derived.by(() => {
    const m = catalog.data?.modes.find((x) => x.id === result?.defaultMode);
    return m ? adminModeFullName(m, catalog.data?.families ?? []) : null;
  });

  $effect(() => {
    head = { heading: W.heading, description: W.description };
    footer = { ...EMPTY_FOOTER, primary: { label: W.overview, run: onOverview } };
  });
</script>

<div class="space-y-4">
  <p class="flex items-start gap-2 text-sm" role="status" aria-live="polite">
    {#if result?.served}
      <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
    {:else}
      <Info class="text-muted-foreground mt-0.5 size-4 shrink-0" aria-hidden="true" />
    {/if}
    <span>{failed ?? doneWords(result, modeName)}</span>
  </p>
  <Link href="/admin/connection-modes" class={buttonVariants({ variant: 'outline', size: 'sm' })}>
    {W.modes}
  </Link>
</div>
