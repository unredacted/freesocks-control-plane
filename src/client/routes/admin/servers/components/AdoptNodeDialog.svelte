<script lang="ts">
  /**
   * Adopt a node that already serves members (docs/servers.md "Adopting a
   * backend"): the operator names the mode it runs; the node is live at once
   * with its current addresses, nothing a member holds changes. A direct node's
   * addresses are found by its name or address unless the operator ticks them.
   * A fronted node whose edge FCP does not run yet is marked so; Edges takes
   * over later. A node Edges already protect keeps its tested addresses
   * (their confirmations carry over) and the address its edges dial. A WebSocket node is given its origin name (what its CDN
   * fronts dial) here, since an adopted machine's settings never change
   * afterwards and Edges dials that name. A REALITY transport that refuses sing-box or Mihomo clients
   * (no minClientVer on an Xray that then refuses them) is named with its fix.
   *
   * Props: open (bindable), slug, node (name + uuid), modes (the setup's), tree (the backend's)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import Link from '@client/components/Link.svelte';
  import { serversPaths } from '../lib/routes';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import { adoptNode, invalidateServers } from '@client/lib/serversApi';
  import type { ModeSetupView, ServerTree } from '../../../../../shared/contracts/servers';
  import { codeOf } from '../lib/run';
  import { adoptRefusalWords, shapeWords } from '../lib/words';
  import { realityRefusalWords } from '@client/lib/realityClientWords';

  interface Props {
    open: boolean;
    slug: string;
    node: { nodeUuid: string; name: string } | null;
    modes: ModeSetupView[];
    tree: ServerTree | null;
  }
  let { open = $bindable(false), slug, node, modes, tree }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  let mode = $state('');
  let externallyFronted = $state(false);
  let originHostname = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let managed = $state(false);
  // Ticked addresses (none: FCP finds them by the node's name or address).
  let hostUuids = $state<string[]>([]);
  // Every opening starts blank: a tick left from another node would adopt
  // that node's address for this one.
  let openedFor: string | null = null;
  $effect(() => {
    const target = open ? (node?.nodeUuid ?? '') : null;
    if (target === openedFor) return;
    openedFor = target;
    error = null;
    managed = false;
    mode = '';
    externallyFronted = false;
    originHostname = '';
    hostUuids = [];
  });
  let picked = $derived(modes.find((m) => m.slug === mode) ?? null);
  let fronted = $derived(!!picked && picked.shape.fronting !== 'direct');
  // A WebSocket node is reached through a CDN front that dials its origin name.
  let websocket = $derived(!!picked && picked.shape.transport === 'ws');
  // The addresses on the picked direct mode's transport, from the last look.
  let candidates = $derived.by(() => {
    if (!picked || fronted || !tree) return [];
    const uuids = new Set(
      tree.profiles.flatMap((p) =>
        p.transports.filter((x) => x.tag === picked!.tag).map((x) => x.transportUuid),
      ),
    );
    // Only what serves members now: a turned-off address is not adopted as live.
    return tree.addresses.filter(
      (a) => !a.isDisabled && !!a.transportUuid && uuids.has(a.transportUuid),
    );
  });
  // The picked mode's transport on this node, when it refuses sing-box or Mihomo
  // clients: adopting puts members on it at once, so the fix is named first.
  let refusal = $derived.by(() => {
    if (!picked || !tree || !node) return null;
    const view = tree.nodes.find((n) => n.nodeUuid === node!.nodeUuid);
    const t = view?.transports.find((x) => x.tag === picked!.tag && x.realityRefusal);
    return t?.realityRefusal ? realityRefusalWords(t.realityRefusal) : null;
  });
  const toggle = (uuid: string, on: boolean) => {
    hostUuids = on ? [...new Set([...hostUuids, uuid])] : hostUuids.filter((u) => u !== uuid);
  };

  async function submit() {
    if (busy || managed || !node || !picked || (websocket && !originHostname.trim())) return;
    error = null;
    busy = true;
    try {
      const named = hostUuids.filter((u) => candidates.some((a) => a.addressUuid === u));
      const r = await adoptNode(slug, {
        nodeUuid: node.nodeUuid,
        mode,
        externallyFronted: fronted && externallyFronted,
        ...(!fronted && named.length > 0 ? { hostUuids: named } : {}),
        ...(websocket && originHostname.trim() !== ''
          ? { originHostname: originHostname.trim() }
          : {}),
      });
      const kept =
        r.carried > 0
          ? ` Its ${r.carried} tested edge address${r.carried === 1 ? '' : 'es'} keep${r.carried === 1 ? 's' : ''} serving members.`
          : '';
      toast.success(
        (r.addresses > 0
          ? `${node.name} adopted with ${r.addresses} address${r.addresses === 1 ? '' : 'es'}.`
          : `${node.name} adopted.`) + kept,
      );
      open = false;
    } catch (e) {
      managed = codeOf(e) === 'servers.node_exists';
      error = managed
        ? 'FCP already manages this node. Open it to check its current settings.'
        : adoptRefusalWords(codeOf(e), modes);
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
</script>

<Dialog.Root bind:open>
  <Dialog.Content
    class="max-h-[calc(100dvh-2rem)] overflow-y-auto [overflow-wrap:anywhere] sm:max-w-md"
  >
    <Dialog.Header>
      <Dialog.Title>Adopt {node?.name ?? 'this node'}</Dialog.Title>
      <Dialog.Description>
        Keep the current addresses on {tree?.instance.name ?? slug}. Members keep their settings.
        Adoption does not install software on the machine.
      </Dialog.Description>
    </Dialog.Header>
    <form
      class="min-w-0 space-y-4"
      onsubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <div class="space-y-1.5">
        <Label for={`${uid}-mode`}>Current connection mode</Label>
        <select
          id={`${uid}-mode`}
          class="bg-background min-h-11 w-full sm:min-h-9 rounded-md border px-3 py-2 text-sm"
          onchange={() => {
            hostUuids = [];
            if (!managed) error = null;
          }}
          bind:value={mode}
        >
          <option value="">Pick a mode</option>
          {#each modes as m (m.slug)}
            <option value={m.slug}>{m.name} ({shapeWords(m.shape)})</option>
          {/each}
        </select>
      </div>
      {#if refusal}
        <!-- A warning: adopting still works, and members on Xray clients connect. -->
        <div
          class="space-y-1 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm"
          role="status"
        >
          <p class="font-medium">{picked?.tag}: {refusal.title}</p>
          <p>{refusal.why}</p>
          <p>{refusal.fix}</p>
        </div>
      {/if}
      {#if candidates.length > 0}
        <fieldset class="space-y-1.5">
          <legend class="text-sm font-medium">Member addresses</legend>
          <p class="text-muted-foreground text-sm">
            Leave blank to match by node name or address. Select addresses to use only those
            instead.
          </p>
          <ul class="space-y-1">
            {#each candidates as a (a.addressUuid)}
              <li class="flex min-h-11 items-center gap-2 sm:min-h-8">
                <Checkbox
                  id={`${uid}-h-${a.addressUuid}`}
                  checked={hostUuids.includes(a.addressUuid)}
                  onCheckedChange={(on) => toggle(a.addressUuid, on === true)}
                />
                <Label
                  for={`${uid}-h-${a.addressUuid}`}
                  class="min-h-11 font-normal break-all sm:min-h-8"
                >
                  {a.remark} ({a.address}:{a.port})
                </Label>
              </li>
            {/each}
          </ul>
        </fieldset>
      {/if}
      {#if websocket}
        <div class="space-y-1.5">
          <Label for={`${uid}-origin`}>Origin hostname</Label>
          <Input
            id={`${uid}-origin`}
            class="min-h-11 sm:min-h-9"
            required
            bind:value={originHostname}
            placeholder="node.example.org"
            autocomplete="off"
            spellcheck="false"
          />
          <p class="text-muted-foreground text-sm">
            Use the name on the origin certificate that the CDN connects to. You cannot change it
            after adoption.
          </p>
        </div>
      {/if}
      {#if fronted}
        <div class="flex items-center gap-3">
          <Switch id={`${uid}-ext`} bind:checked={externallyFronted} />
          <Label for={`${uid}-ext`} class="min-h-11 font-normal sm:min-h-8">
            An external service manages the edge for now
          </Label>
        </div>
      {/if}
      {#if error}
        <p role="alert" class="text-destructive text-sm">
          {error}
          {#if managed && node}
            <Link
              class="block min-h-11 py-2 text-primary underline"
              href={serversPaths.node(node.nodeUuid, { backend: slug })}
            >
              Open node
            </Link>
          {/if}
        </p>
      {:else if picked}
        <p class="bg-muted rounded-lg p-3 text-sm">
          Adopting makes <strong>{node?.name}</strong> live immediately in {picked.name} mode.
        </p>
      {/if}
      <Dialog.Footer class="max-sm:[&_button]:min-h-11">
        <Button type="button" variant="outline" onclick={() => (open = false)}>Close</Button>
        <Button
          type="submit"
          disabled={busy || managed || !picked || (websocket && !originHostname.trim())}
        >
          Adopt and go live
        </Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
