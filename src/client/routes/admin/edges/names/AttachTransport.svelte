<script lang="ts">
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Label } from '@client/components/ui/label';
  import { serverSummaryQuery, serverTreeQuery } from '@client/lib/serversApi';
  import { transportName } from '@client/lib/transportName';

  let {
    busy,
    onAttach,
    onCancel,
  }: {
    busy: boolean;
    onAttach: (backend: string, tag: string, uuid: string, takeNames: boolean) => void;
    onCancel: () => void;
  } = $props();
  const uid = $props.id();
  const SELECT =
    'border-border bg-background w-full min-h-9 max-sm:min-h-11 rounded-md border px-2 py-1.5';
  const summary = serverSummaryQuery();
  const backends = $derived((summary.data?.instances ?? []).filter((i) => i.observable));
  let backend = $state('');
  let uuid = $state('');
  let takeNames = $state(true);
  // Keep a pending read and any same-tag transports tied to their own backend.
  const tree = serverTreeQuery(() => backend || null);
  const transports = $derived(
    (tree.data?.profiles ?? []).flatMap((p) =>
      p.transports.filter((i) => i.security === 'reality').map((i) => ({ ...i, profile: p.name })),
    ),
  );
  const chosen = $derived(
    !summary.isError && !tree.isError && backends.some((b) => b.slug === backend)
      ? transports.find((t) => t.transportUuid === uuid)
      : undefined,
  );
  const names = $derived(chosen?.serverNames?.length ?? 0);
</script>

<form
  class="bg-muted/30 flex flex-wrap items-end gap-3 border-t p-4 text-sm max-sm:[&_button]:min-h-11"
  onsubmit={(e) => {
    e.preventDefault();
    if (!busy && chosen) onAttach(backend, chosen.tag, chosen.transportUuid, takeNames);
  }}
>
  <label class="min-w-0 grow basis-48">
    <span class="mb-1 block">Backend</span>
    <select
      class={SELECT}
      disabled={busy || !backends.length || summary.isError}
      bind:value={backend}
      onchange={() => (uuid = '')}
    >
      <option value="">{summary.isPending ? 'Loading…' : 'Choose a backend'}</option>
      {#each backends as b (b.slug)}
        <option value={b.slug}>{b.name}{b.name !== b.slug ? ` · ${b.slug}` : ''}</option>
      {/each}
    </select>
  </label>
  <label class="min-w-0 grow basis-72">
    <span class="mb-1 block">REALITY transport</span>
    <select class={SELECT} disabled={busy || !transports.length || tree.isError} bind:value={uuid}>
      <option value="">{backend && tree.isPending ? 'Loading…' : 'Choose a transport'}</option>
      {#each transports as t (t.transportUuid)}
        <option value={t.transportUuid}>
          {transportName(t.tag)}{t.port ? ` · ${t.port}` : ''} · {t.profile}{t.realityTarget
            ? ` · ${t.realityTarget}`
            : ''}
        </option>
      {/each}
    </select>
  </label>
  {#if summary.isError || (backend && tree.isError)}
    <p role="alert" class="text-warning basis-full">
      Could not load {summary.isError ? 'backends' : 'transports'}.
      <Button
        type="button"
        variant="outline"
        size="sm"
        onclick={() => (summary.isError ? summary.refetch() : tree.refetch())}
      >
        Retry
      </Button>
    </p>
  {:else if summary.data && !backends.length}
    <p role="status" class="text-muted-foreground basis-full">No observable backends.</p>
  {:else if backend && tree.data && !transports.length}
    <p role="status" class="text-muted-foreground basis-full">
      No REALITY transports found. Refresh this backend under Nodes.
    </p>
  {:else}
    {#if names > 0}
      <div class="flex basis-full items-start gap-2">
        <Checkbox id={`${uid}-take`} bind:checked={takeNames} disabled={busy} />
        <Label for={`${uid}-take`} class="leading-snug font-normal">
          Import and check {names === 1 ? 'the existing SNI' : `all ${names} existing SNIs`}. They
          stay on the transport.
        </Label>
      </div>
    {/if}
    <p class="text-muted-foreground basis-full">
      The cover sites must match. Attaching a transport sends nothing to its nodes.
    </p>
  {/if}
  <Button type="submit" size="sm" disabled={busy || !chosen}>Attach</Button>
  <Button type="button" variant="ghost" size="sm" disabled={busy} onclick={onCancel}>Cancel</Button>
</form>
