<script lang="ts">
  import MoreText from '../../edges/components/MoreText.svelte';
  /**
   * One enrolled node's way to members (docs/servers.md "Node lifecycle"):
   * its sentence, the five stages to members while it is on its way
   * (OnlineStages, as Add a node shows them), FCP's app check on a direct node
   * with the hand test only as its fallback (DirectProof), the review card with Approve
   * (NodeApprovalCard), and the quiet actions: finish maintenance. Nothing
   * here reaches a member before the commit.
   *
   * Retiring starts from the header's More menu (NodeActions, "Retire node…");
   * once a retirement exists this section shows its steps (retirementSteps):
   * the one it is on and why it waits there. A retirement the node role asked
   * for waits here, with the node still serving, for "Decide the retirement" or
   * "Reject the request". It ends with "The machine is gone" when nothing will
   * report the wipe: an adopted node's at once, any other's once the node role's
   * own ack is 30 minutes overdue (its machine gone, or wiped by hand; the confirm
   * then asks for the node's name).
   *
   * A fronted node goes live through its protection in Edges (Start, try each
   * address, approve go-live, all in the protect sheet): this page links there
   * ("Protect this node" / "Open progress") and mirrors the approval card while
   * the protection waits for it. A fronted node closed with no protection open
   * whose approval takes it live by itself (the review's `display.atOnce`: after a
   * maintenance on the addresses it already has, or an adopted node whose edge
   * FCP does not run) shows the approval card here instead of sending the
   * operator to protect it again. A node an Edges origin already protects has
   * its edges panel on the same page: protecting it again starts there
   * ("Protect again"), never in the protect sheet.
   *
   * Props: slug, intent (NodeIntentView), origin (an Edges origin protects it),
   *   onFront? (open the protect sheet for this node; default: on Overview),
   *   onOpenRun? (a fronting run's progress; default: on Overview),
   *   inlineRunId? (the run whose progress the page shows inline: its protection
   *   then gets one line here, never a second approval card or "Open progress")
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Check from '@lucide/svelte/icons/check';
  import Circle from '@lucide/svelte/icons/circle';
  import CircleDot from '@lucide/svelte/icons/circle-dot';
  import { Button } from '@client/components/ui/button';
  import {
    confirmWiped,
    decideNodeEndpoint,
    finishMaintenance,
    invalidateServers,
    rejectRetirement,
    retireNode,
    reviewQuery,
  } from '@client/lib/serversApi';
  import Link from '@client/components/Link.svelte';
  import { router } from '@client/stores/router.svelte';
  import type { NodeIntentView } from '../../../../../shared/contracts/servers';
  import ConfirmDialog from '../../edges/components/ConfirmDialog.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import { serversPaths } from '../lib/routes';
  import StatusDot from '../../edges/simple/StatusDot.svelte';
  import { codeOf } from '../lib/run';
  import {
    canConfirmWipe,
    protectionWords,
    retirementSteps,
    serverErrorWords,
    stageWords,
    stoppedRunWords,
    wipeConfirmWords,
  } from '../lib/words';
  import DirectProof from './DirectProof.svelte';
  import NodeApprovalCard from './NodeApprovalCard.svelte';
  import OnlineStages from './OnlineStages.svelte';

  let {
    slug,
    intent,
    origin = false,
    onFront,
    onOpenRun,
    inlineRunId = null,
    summary,
  }: {
    slug: string;
    intent: NodeIntentView;
    origin?: boolean;
    onFront?: () => void;
    onOpenRun?: (runId: string) => void;
    inlineRunId?: string | null;
    summary?: string;
  } = $props();
  const qc = useQueryClient();

  let busy = $state(false);
  let retireOpen = $state(false);
  let wipedOpen = $state(false);

  async function run(fn: () => Promise<unknown>) {
    busy = true;
    try {
      await fn();
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
  // The decision on a retirement the node role asked for (keep-dark, the only one offered),
  // or turning the request down: the node serves on as it did while it waited.
  const decide = () =>
    run(async () => {
      retireOpen = false;
      await retireNode(slug, intent.id, { disposition: 'keep-dark' });
    });
  const reject = () =>
    run(async () => {
      await rejectRetirement(slug, intent.id);
      toast.success(`${intent.name} keeps serving its members.`);
    });
  // An address the node role reported, held until decided here.
  let pending = $derived(intent.pendingEndpoint);
  // Every field the approval would change, old and new.
  let endpointChanges = $derived.by(() => {
    if (!pending) return [];
    const c = pending.current;
    const rows: { label: string; from: string; to: string }[] = [];
    const add = (label: string, from: string | null, to: string | null) => {
      if (from !== to) rows.push({ label, from: from ?? 'none', to: to ?? 'none' });
    };
    add(
      'Backend reaches it at',
      `${c.managementAddress}:${c.managementPort}`,
      `${pending.managementAddress}:${pending.managementPort}`,
    );
    add('Public IPv4', c.publicV4, pending.publicV4);
    add('Public IPv6', c.publicV6, pending.publicV6);
    return rows;
  });
  const decideEndpoint = (approve: boolean) =>
    run(async () => {
      if (!pending) return;
      await decideNodeEndpoint(slug, intent.id, approve, pending.at);
      toast.success(
        approve
          ? `${intent.name} moves to its new address. Finish maintenance once it checks out.`
          : `${intent.name} stays at its address.`,
      );
    });

  let direct = $derived(intent.mode.shape.fronting === 'direct');
  // FCP's app check (the hand test only as its fallback), until the node is approved.
  let canTest = $derived(direct && intent.stage === 'machine_ready');
  // Between enrollment and its approval: the stages, as Add a node shows them.
  let onTheWay = $derived(
    !intent.retirement &&
      !intent.maintenance &&
      ['registered', 'bootstrap_available', 'machine_applied', 'machine_ready'].includes(
        intent.stage,
      ),
  );
  let reviewable = $derived(
    intent.stage === 'candidates_verified' || intent.stage === 'awaiting_approval',
  );
  // A fronted node with no protection open, at a point where protecting it is the next
  // step. A live one gets a quiet "Open fronting" instead: the protect sheet opens on it
  // and says so when it is already protected (re-protecting after a removal starts there).
  let unprotected = $derived(!direct && !intent.protection && !intent.retirement);
  let canProtect = $derived(unprotected && (intent.stage === 'machine_ready' || reviewable));
  let canReprotect = $derived(unprotected && intent.stage === 'live' && !origin);
  // Closed with no protection open: the review says whether its approval takes it
  // live by itself (read only then; the approval card shares the same query).
  let closedUnprotected = $derived(unprotected && intent.stage !== 'live');
  const review = reviewQuery(
    () => slug,
    () => (closedUnprotected ? intent.id : null),
  );
  let atOnce = $derived(closedUnprotected ? (review.data?.display.atOnce ?? null) : null);
  let words = $derived(
    atOnce && !intent.maintenance
      ? {
          dot: 'amber' as const,
          sentence:
            atOnce === 'kept'
              ? 'Closed. Approve it to reopen it on the addresses it already has.'
              : 'Closed. Approve it to reopen it through the front it already has.',
        }
      : stageWords(intent),
  );
  // The fronted mirror of the approval card, while the protection waits for it.
  let mirrorWanted = $derived(
    !direct &&
      !intent.retirement &&
      intent.protection?.state === 'needs_you' &&
      intent.protection.need === 'node_not_approved' &&
      intent.stage !== 'activating',
  );
  // The page already shows this protection's progress (its approval card included).
  let inlineRun = $derived(!!inlineRunId && intent.protection?.runId === inlineRunId);
  let mirrorShown = $derived(mirrorWanted && !inlineRun);
  // The approval card carries Finish maintenance itself (here or in the inline
  // progress): the row below leaves it out.
  let cardShown = $derived((direct && reviewable) || mirrorWanted || !!atOnce);
  const protect = () =>
    onFront
      ? onFront()
      : router.navigate(
          edgesPaths.home({ protect: '1', server: slug, node: intent.nodeUuid ?? undefined }),
        );
  const openRun = (runId: string) =>
    onOpenRun ? onOpenRun(runId) : router.navigate(edgesPaths.home({ run: runId }));
  let needsDecision = $derived(intent.retirement?.stage === 'needs_admin');
  // Nothing will report the wipe: the role never runs an adopted machine, and a
  // role-run one has not acked within the grace (gone, or wiped by hand). The
  // retirement waits for whoever cleaned it up to say so. A minute's tick moves
  // a page left open past the grace.
  let tick = $state(Date.now());
  $effect(() => {
    if (intent.retirement?.stage !== 'ready_to_wipe' || intent.adopted) return;
    const t = setInterval(() => (tick = Date.now()), 60_000);
    return () => clearInterval(t);
  });
  let needsWipeConfirmation = $derived(canConfirmWipe(intent, tick));
  let wipeWords = $derived(wipeConfirmWords(intent));
  const showProgress = $derived(
    intent.stage !== 'live' ||
      intent.retirement ||
      intent.maintenance ||
      !intent.modeEnabled ||
      intent.state === 'blocked' ||
      intent.disposition !== 'live' ||
      intent.origin.hostname ||
      intent.protection ||
      intent.stoppedRun ||
      canReprotect,
  );
  let steps = $derived(
    intent.retirement
      ? retirementSteps(
          {
            adopted: intent.adopted,
            retirement: intent.retirement,
            disposition: intent.disposition,
          },
          tick,
        )
      : [],
  );
</script>

<!-- A live node with no pending work already has its status in the header. -->
{#if showProgress}
  <section
    aria-labelledby="activation"
    class="bg-popover rounded-xl border p-4 text-sm [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11"
  >
    <h2 id="activation" class="mb-3 text-base font-semibold">
      {intent.retirement
        ? 'Retirement'
        : intent.maintenance
          ? 'Maintenance'
          : reviewable
            ? 'Review ' + intent.mode.name
            : intent.stage === 'live'
              ? 'Member access'
              : 'Setup progress'}
    </h2>
    {#if words.sentence !== summary && (atOnce || !reviewable || intent.state === 'blocked')}
      <p class="flex items-center gap-2 text-sm" role="status">
        <StatusDot dot={words.dot} />
        <span>{intent.mode.name}. {words.sentence}</span>
      </p>
    {/if}
    {#if pending && !intent.retirement}
      <div
        class="mt-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm"
        role="status"
      >
        <p class="m-0">
          The node role reports this node at a new address. Nothing moves until you decide.
        </p>
        <ul class="m-0 mt-1 list-none space-y-0.5 p-0">
          {#each endpointChanges as ch (ch.label)}
            <li>
              {ch.label}: <span class="font-mono">{ch.from}</span> to
              <span class="font-mono">{ch.to}</span>
            </li>
          {/each}
        </ul>
        <p class="text-muted-foreground m-0 mt-1">
          Approving closes the node for maintenance and moves its backend address and DNS record.
          Reject it if you did not move this machine.
        </p>
        <div class="mt-2 flex flex-wrap gap-2">
          <Button size="sm" disabled={busy} onclick={() => decideEndpoint(true)}>
            Approve the new address
          </Button>
          <Button size="sm" variant="outline" disabled={busy} onclick={() => decideEndpoint(false)}>
            Reject
          </Button>
        </div>
      </div>
    {/if}
    {#if !intent.modeEnabled && !intent.retirement}
      <p
        class="mt-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm"
        role="status"
      >
        {intent.mode.name} is turned off, so no member gets this node{intent.stage === 'live'
          ? ''
          : ' once it is live'}.
        <Link href="/admin/connection-modes" class="text-primary underline underline-offset-4">
          Turn it on in Connection modes
        </Link>
      </p>
    {/if}
    {#if steps.length > 0}
      <ol
        class="bg-card mt-3 space-y-2 rounded-md border p-3 text-sm"
        aria-label="Retirement steps"
      >
        {#each steps as st (st.key)}
          <li class="flex gap-2" aria-current={st.state === 'current' ? 'step' : undefined}>
            {#if st.state === 'done'}
              <Check
                class="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                aria-hidden="true"
              />
            {:else if st.state === 'current'}
              <CircleDot
                class="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400"
                aria-hidden="true"
              />
            {:else}
              <Circle class="text-muted-foreground mt-0.5 size-4 shrink-0" aria-hidden="true" />
            {/if}
            <span class="min-w-0">
              <span
                class={st.state === 'todo'
                  ? 'text-muted-foreground'
                  : st.state === 'current'
                    ? 'font-medium'
                    : ''}
              >
                {st.label}
              </span><span class="sr-only">
                {st.state === 'done' ? ', done' : st.state === 'current' ? ', now' : ', next'}
              </span>
              {#if st.why}
                <span class="text-muted-foreground block">{st.why}</span>
              {/if}
            </span>
          </li>
        {/each}
      </ol>
    {/if}
    {#if intent.origin.hostname}
      <p class="text-muted-foreground mt-1 text-sm">
        Node hostname {intent.origin.hostname}{intent.origin.dns === 'resolves'
          ? ', resolving'
          : intent.origin.dns === 'conflict'
            ? ', but another record holds it'
            : ''}.
      </p>
    {/if}

    {#if onTheWay}
      <div class="bg-card mt-3 rounded-md border p-3">
        <OnlineStages {intent} fronted={!direct} />
      </div>
    {/if}

    {#if canTest}
      <div class="mt-3"><DirectProof {slug} {intent} /></div>
    {/if}

    {#if !direct && !intent.protection && !intent.retirement && intent.stoppedRun}
      <!-- The newest fronting run stopped: its card (with Try again) is the way on. -->
      {@const r = intent.stoppedRun}
      <div
        class="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm"
      >
        <span>{stoppedRunWords(r.need)}</span>
        <Button size="sm" variant="outline" onclick={() => openRun(r.runId)}>Open progress</Button>
      </div>
    {/if}

    {#if direct && reviewable}
      <div class="mt-3">
        <NodeApprovalCard
          {slug}
          intentId={intent.id}
          nodeName={intent.name}
          fronted={false}
          maintenance={intent.maintenance}
        />
      </div>
    {:else if !direct && intent.protection && !intent.retirement && inlineRun}
      <p class="text-muted-foreground mt-3 text-sm">
        Its fronting progress is shown above, with anything it needs from you.
      </p>
    {:else if !direct && intent.protection && !intent.retirement}
      {@const p = intent.protection}
      <div
        class="bg-card mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"
      >
        <span>{protectionWords(p, intent.stage)}</span>
        <Button size="sm" variant="outline" onclick={() => openRun(p.runId)}>Open progress</Button>
      </div>
      {#if mirrorShown}
        <div class="mt-3">
          <NodeApprovalCard
            {slug}
            intentId={intent.id}
            nodeName={intent.name}
            fronted
            maintenance={intent.maintenance}
          />
        </div>
      {/if}
    {:else if atOnce}
      <div class="mt-3">
        <NodeApprovalCard
          {slug}
          intentId={intent.id}
          nodeName={intent.name}
          fronted
          maintenance={intent.maintenance}
        />
      </div>
    {:else if canProtect && origin}
      <div class="bg-card mt-3 space-y-3 rounded-md border p-3 text-sm">
        <p>
          <MoreText
            text="Front again makes new addresses: test each one, then approve go-live. Without that, it goes live again through the addresses it has."
          />
        </p>
        <!-- Front again lives on the node's Addresses tab (it rebuilds this origin's
             addresses); the protect sheet only fronts a node no origin covers. -->
        {#if intent.nodeUuid}
          <Link
            href={`${serversPaths.node(intent.nodeUuid, { backend: slug })}&tab=ways`}
            class="text-primary inline-flex min-h-11 items-center font-semibold hover:underline"
          >
            Front again from Addresses
          </Link>
        {/if}
      </div>
    {:else if canProtect}
      <div class="bg-card mt-3 space-y-3 rounded-md border p-3 text-sm">
        <p>
          <MoreText
            text="Members reach this node through provider addresses. Front it, test each new address, then approve go-live."
          />
        </p>
        <Button size="sm" onclick={protect}>Front this node</Button>
      </div>
    {/if}

    <div class="mt-3 flex flex-wrap gap-2 empty:hidden">
      {#if intent.maintenance && !cardShown}
        <Button
          size="sm"
          variant="outline"
          disabled={busy}
          onclick={() => run(() => finishMaintenance(slug, intent.id))}
        >
          Finish maintenance
        </Button>
      {/if}
      {#if canReprotect}
        <Button size="sm" variant="outline" onclick={protect}>Open fronting</Button>
      {/if}
      {#if needsWipeConfirmation}
        <Button size="sm" variant="outline" disabled={busy} onclick={() => (wipedOpen = true)}>
          The machine is gone
        </Button>
      {/if}
      {#if needsDecision}
        <Button size="sm" variant="destructive" disabled={busy} onclick={() => (retireOpen = true)}>
          Decide the retirement
        </Button>
        {#if intent.disposition !== 'retiring'}
          <Button size="sm" variant="outline" disabled={busy} onclick={reject}>
            Reject the request
          </Button>
        {/if}
      {/if}
    </div>
  </section>
{/if}

<ConfirmDialog
  bind:open={wipedOpen}
  title={wipeWords.title}
  body={wipeWords.body}
  typed={wipeWords.typed}
  confirmLabel="It is gone"
  onConfirm={() =>
    run(async () => {
      wipedOpen = false;
      await confirmWiped(slug, intent.id);
    })}
/>
<ConfirmDialog
  bind:open={retireOpen}
  title={`Retire ${intent.name}?`}
  body={'The node role asked to retire it. Members on it get the unavailable answer until they are moved. Its addresses, fronts and records are removed. ' +
    (intent.adopted
      ? 'Clean up the machine yourself, then confirm here.'
      : 'The role then wipes the machine.')}
  typed={intent.name}
  confirmLabel="Retire"
  danger
  onConfirm={decide}
/>
