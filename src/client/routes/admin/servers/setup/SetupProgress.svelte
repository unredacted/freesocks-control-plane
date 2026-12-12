<script lang="ts">
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import type { BackendSetupView } from '@shared/contracts/servers';
  import { edgesPaths } from '../../edges/lib/routes';
  import { serverErrorWords } from '../lib/words';
  import { runLines } from './setupModel';

  let { view }: { view: BackendSetupView } = $props();
  const lines = $derived(runLines(view));
  const current = $derived(lines.find((l) => l.state === 'running' || l.state === 'bad'));
  const ready = $derived(view.state === 'ready' && !view.running);
  const completed = $derived(lines.filter((l) => l.state === 'done').length);
</script>

<section class="bg-card space-y-3 rounded-xl border p-4 text-sm" data-slot="setup-run">
  <div role="status" class="flex items-center gap-2 font-semibold">
    {#if ready}
      <CircleCheck class="text-success size-4" aria-hidden="true" />
      {view.adopted ? 'Backend adopted' : 'Setup complete'}
    {:else if view.running}
      <LoaderCircle class="text-info size-4 shrink-0 animate-spin" aria-hidden="true" />
      {current?.label ?? 'Setting up backend…'}
    {:else}
      <CircleX class="text-destructive size-4 shrink-0" aria-hidden="true" />
      {current?.label ?? 'Setup stopped'}
    {/if}
  </div>
  {#if !ready && !view.running}
    <p class="text-destructive" role="alert">{serverErrorWords(view.code)}</p>
    {#if view.code?.startsWith('servers.family_')}
      <a
        href={edgesPaths.sniLists()}
        target="_blank"
        rel="noopener noreferrer"
        class="text-primary inline-flex items-center underline max-sm:min-h-11"
      >
        Open SNI lists in a new tab
      </a>
    {/if}
  {/if}
  {#if !ready}
    <div class="flex gap-1" aria-hidden="true">
      {#each lines as line (line.id)}
        <span
          class="bg-border h-1.5 flex-1 rounded-full data-[state=done]:bg-primary data-[state=bad]:bg-destructive data-[state=running]:bg-info"
          data-state={line.state}
        ></span>
      {/each}
    </div>
    <p class="text-muted-foreground text-xs">
      {completed} of {lines.length} steps complete{view.running
        ? '. You can close this while setup runs.'
        : '.'}
    </p>
  {/if}
</section>
