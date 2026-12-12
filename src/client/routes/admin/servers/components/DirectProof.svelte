<script lang="ts">
  /**
   * How a direct node is proven before members get it (docs/servers.md "Node
   * lifecycle"): FCP's own app check, real client apps connecting through the
   * node's test links. It starts by itself when the machine is ready; this
   * shows where it is, why it failed, and "Check again".
   *
   * The hand test (a test link per SNI and a "Confirm test" button) is the FALLBACK:
   * shown only when the check could not say (`unchecked`: no check service on
   * this deployment, no app for the transport, the service busy). The server
   * refuses a tick anywhere else (`handTestAllowed`).
   *
   * With no check yet (a node that was ready before the check existed) it
   * offers "Check now"; the server records `unchecked` at once where no check
   * service exists, which brings the hand test up.
   *
   * Shared by the node page (ActivationSection) and Add a node's Online step.
   *
   * Props: slug, intent (NodeIntentView), compact? (no box around it)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import Check from '@lucide/svelte/icons/check';
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import {
    buildDirectTestLink,
    confirmDirect,
    invalidateServers,
    runAppCheck,
  } from '@client/lib/serversApi';
  import { CLIENT_CHECK_COPY } from '@client/lib/edgeCodes';
  import type { DirectTestLink, NodeIntentView } from '../../../../../shared/contracts/servers';
  import TestLink from '../../edges/simple/TestLink.svelte';
  import { codeOf } from '../lib/run';
  import { serverErrorWords } from '../lib/words';

  let {
    slug,
    intent,
    compact = false,
  }: { slug: string; intent: NodeIntentView; compact?: boolean } = $props();
  const qc = useQueryClient();

  let busy = $state(false);
  let link = $state<DirectTestLink | null>(null);
  let ticked = $state(false);
  let error = $state<string | null>(null);

  const check = $derived(intent.appCheck);
  const proven = $derived(
    intent.stage === 'candidates_verified' || intent.stage === 'awaiting_approval',
  );
  const copy = $derived(
    check?.code
      ? (CLIENT_CHECK_COPY as Record<string, { label: string; explain: string; fix?: string }>)[
          check.code
        ]
      : undefined,
  );
  const why = $derived(copy ? copy.explain : check?.code ? serverErrorWords(check.code) : null);

  async function run(fn: () => Promise<unknown>) {
    if (busy) return;
    error = null;
    busy = true;
    try {
      await fn();
    } catch (e) {
      error = serverErrorWords(codeOf(e));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
  const again = () => run(() => runAppCheck(slug, intent.id));
  const buildLink = () =>
    run(async () => {
      link = await buildDirectTestLink(slug, intent.id);
      ticked = false;
    });
  const works = () =>
    run(async () => {
      if (!link) return;
      await confirmDirect(slug, intent.id, link.binding);
      ticked = true;
    });
</script>

<div
  class={compact ? 'space-y-3' : 'bg-card space-y-3 rounded-md border p-3'}
  data-slot="direct-proof"
>
  {#if proven}
    <p class="flex items-start gap-2 text-sm">
      <Check class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <span>
        {check?.state === 'passed'
          ? "FCP's app check passed: real apps connect and come out of this node."
          : 'Tested. It works for members.'}
      </span>
    </p>
  {:else if check?.state === 'running'}
    <p class="flex items-start gap-2 text-sm" role="status">
      <LoaderCircle
        class="text-muted-foreground mt-0.5 size-4 shrink-0 animate-spin"
        aria-hidden="true"
      />
      <span>Testing with real apps. Results usually arrive within a minute.</span>
    </p>
  {:else if !check || check.state === 'passed'}
    <!-- No check for this machine yet (a node that was ready before the check
         existed), or a pass whose proof a later change took away: start it. -->
    <div class="space-y-2">
      <p class="text-sm">
        <span class="font-medium">Check that members can connect.</span>
        <span class="text-muted-foreground block">
          FCP tests the current settings with real apps in about a minute.
        </span>
      </p>
      <Button size="sm" class="max-sm:min-h-11" variant="outline" disabled={busy} onclick={again}>
        Check now
      </Button>
    </div>
  {:else if check.state === 'failed'}
    <div class="space-y-2" role="alert">
      <p class="flex items-start gap-2 text-sm">
        <CircleAlert class="text-destructive mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span>
          <span class="font-medium">App check failed.</span>
          {#if why}
            <span class="text-muted-foreground block">
              {why}
            </span>
          {/if}
          {#if copy?.fix}<span class="mt-1 block">{copy.fix}</span>{/if}
        </span>
      </p>
      <Button size="sm" class="max-sm:min-h-11" variant="outline" disabled={busy} onclick={again}>
        Check again
      </Button>
    </div>
  {:else}
    <!-- unchecked: the check could not say. The hand test is the fallback. -->
    <div class="space-y-3">
      <p class="text-sm">
        <span class="font-medium">
          App check unavailable{copy ? ` · ${copy.label}` : ''}.
        </span>
        <span class="text-muted-foreground block">
          Open each test link in an app. Confirm only after a page loads through every link.
        </span>
      </p>
      {#if link}
        {#if ticked}
          <p class="text-success flex items-center gap-1 text-sm">
            <Check class="size-4" aria-hidden="true" /> Works
          </p>
        {:else}
          {#each link.links as l (l.link)}
            {#if link.links.length > 1}
              <p class="text-sm font-medium break-all">
                {l.endpoint ? `${l.sni} at ${l.endpoint}` : l.sni}
              </p>
            {/if}
            <TestLink
              link={l.link}
              label={link.links.length > 1
                ? `Copy the test link for ${intent.name} with ${l.sni}`
                : `Copy the test link for ${intent.name}`}
            />
          {/each}
          <div class="flex flex-wrap gap-2">
            <Button class="h-11 sm:h-9" disabled={busy} onclick={works}>Confirm test</Button>
            <Button class="h-11 sm:h-9" variant="ghost" disabled={busy} onclick={again}>
              Check again
            </Button>
          </div>
        {/if}
      {:else}
        <div class="flex flex-wrap gap-2">
          <Button
            size="sm"
            class="max-sm:min-h-11"
            variant="outline"
            disabled={busy}
            onclick={buildLink}
          >
            Build a test link
          </Button>
          <Button size="sm" class="max-sm:min-h-11" variant="ghost" disabled={busy} onclick={again}>
            Check again
          </Button>
        </div>
      {/if}
    </div>
  {/if}
  {#if error}<p role="alert" class="text-destructive text-sm">{error}</p>{/if}
</div>
