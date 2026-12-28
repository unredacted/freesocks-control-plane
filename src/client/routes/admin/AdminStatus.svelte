<script lang="ts">
  import AdminLayout from './AdminLayout.svelte';
  import {
    Card,
    CardHeader,
    CardTitle,
    CardDescription,
    CardContent,
  } from '@client/components/ui/card';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import * as Select from '@client/components/ui/select';
  import { Skeleton } from '@client/components/ui/skeleton';
  import AdminListState from './AdminListState.svelte';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { mergeMatrixColumns } from '../../lib/matrixColumns';
  import { humanizeSlug } from '../../lib/humanize';
  import { countryName } from '../../lib/countries';
  import Link from '../../components/Link.svelte';
  import { edgesPaths } from './edges/lib/routes';
  import {
    adminConnectionModesQuery,
    adminStatusIncidentsQuery,
    adminStatusPageQuery,
    queryKeys,
  } from '../../lib/queries';
  import {
    AdminStatusIncidentCreateResponse,
    AdminStatusPageConfig,
    type AdminConfigFetchThresholds,
    type StatusIncident,
    type CensorshipCell,
  } from '../../../shared/contracts/status';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { z } from 'zod';
  import { toast } from 'svelte-sonner';

  /**
   * Admin Status page: the operator-facing half of the public /status page.
   * Publish + resolve incidents, curate the censorship-availability matrix
   * (country × connection mode). Load bands come from the nodes' CPU load and
   * need no setting. Writes go to the `status.*` namespace; nothing here needs
   * a redeploy. English-only
   * (admin CMS convention).
   */
  const page = adminStatusPageQuery();
  const incidents = adminStatusIncidentsQuery();
  const qc = useQueryClient();

  const modeCatalog = adminConnectionModesQuery();
  // Columns come from the ADMIN catalog (incl. disabled modes) merged with any
  // id still present in stored rows: the old publicConfig-derived set dropped
  // disabled modes, so the next save silently ERASED their stored cells.
  const MODES = $derived(
    mergeMatrixColumns(
      (modeCatalog.data?.modes ?? []).map((m) => m.id),
      page.data?.rows ?? [],
    ),
  );
  let modeById = $derived(new Map((modeCatalog.data?.modes ?? []).map((m) => [m.id, m])));
  function columnLabel(id: string): string {
    const m = modeById.get(id);
    if (!m) return `${humanizeSlug(id)} (removed)`;
    return (m.label ?? humanizeSlug(id)) + (m.enabled ? '' : ' (disabled)');
  }
  // The grid must actually track the column count — grid-cols-[...repeat(auto,6rem)]
  // is invalid CSS and never was a per-mode template.
  let matrixGridStyle = $derived(`grid-template-columns: 9rem 1fr repeat(${MODES.length}, 6rem);`);

  function invalidate() {
    void qc.invalidateQueries({ queryKey: queryKeys.adminStatusPage });
    void qc.invalidateQueries({ queryKey: queryKeys.adminStatusIncidents });
  }

  // --- incident editor ------------------------------------------------------

  type IncidentDraft = {
    id: string | null; // null = creating
    title: string;
    body: string;
    severity: StatusIncident['severity'];
    locationCodes: string; // comma-separated in the UI
    startedAtLocal: string; // <input type="datetime-local">
  };

  let editor = $state<IncidentDraft | null>(null);

  function toLocalInput(ms: number): string {
    const d = new Date(ms);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function openCreate() {
    editor = {
      id: null,
      title: '',
      body: '',
      severity: 'degraded',
      locationCodes: '',
      startedAtLocal: toLocalInput(Date.now()),
    };
  }

  function openEdit(i: StatusIncident) {
    editor = {
      id: i.id,
      title: i.title,
      body: i.body ?? '',
      severity: i.severity,
      locationCodes: i.locationCodes.join(', '),
      startedAtLocal: toLocalInput(i.startedAt),
    };
  }

  const saveIncident = createMutation(() => ({
    mutationFn: async (draft: IncidentDraft) => {
      const input = {
        title: draft.title,
        body: draft.body,
        severity: draft.severity,
        locationCodes: draft.locationCodes
          .split(',')
          .map((c) => c.trim())
          .filter(Boolean),
        startedAt: new Date(draft.startedAtLocal).getTime(),
      };
      if (draft.id) {
        await apiClient.patch(`/api/v1/admin/status/incidents/${draft.id}`, input, z.null());
        return null;
      }
      return apiClient.post(
        '/api/v1/admin/status/incidents',
        input,
        AdminStatusIncidentCreateResponse,
      );
    },
    onSuccess: () => {
      toast.success('Incident saved');
      editor = null;
      invalidate();
    },
    onError: (e) => toast.error(apiErrorMessage(e)),
  }));

  const resolveIncident = createMutation(() => ({
    mutationFn: ({ id, resolve }: { id: string; resolve: boolean }) =>
      apiClient.patch(`/api/v1/admin/status/incidents/${id}`, { resolve }, z.null()),
    onSuccess: (_d, v) => {
      toast.success(v.resolve ? 'Incident resolved' : 'Incident re-opened');
      invalidate();
    },
    onError: (e) => toast.error(apiErrorMessage(e)),
  }));

  const deleteIncident = createMutation(() => ({
    mutationFn: (id: string) => apiClient.delete(`/api/v1/admin/status/incidents/${id}`, z.null()),
    onSuccess: () => {
      toast.success('Incident deleted');
      invalidate();
    },
    onError: (e) => toast.error(apiErrorMessage(e)),
  }));

  // --- censorship matrix ------------------------------------------------------

  type MatrixDraftRow = {
    countryCode: string;
    label: string;
    cells: Record<string, CensorshipCell | ''>;
  };
  let matrixDraft = $state<MatrixDraftRow[] | null>(null);

  // One row per country on the censored-country list, in its order (the server
  // keeps the stored rows of countries that left the list).
  function matrixRows(): MatrixDraftRow[] {
    if (matrixDraft) return matrixDraft;
    const stored = new Map((page.data?.rows ?? []).map((r) => [r.countryCode, r]));
    return (page.data?.countries ?? []).map((code) => {
      const r = stored.get(code);
      return {
        countryCode: code,
        label: r?.label ?? '',
        cells: Object.fromEntries(MODES.map((m) => [m, r?.cells[m] ?? ''])),
      };
    });
  }
  function setMatrix(rows: MatrixDraftRow[]) {
    matrixDraft = rows;
  }
  function setMatrixCell(idx: number, modeId: string, val: string) {
    setMatrix(
      matrixRows().map((r, i) =>
        i === idx ? { ...r, cells: { ...r.cells, [modeId]: val as CensorshipCell | '' } } : r,
      ),
    );
  }

  const saveMatrix = createMutation(() => ({
    mutationFn: () =>
      apiClient.patch(
        '/api/v1/admin/status/page',
        {
          rows: matrixRows().map((r) => ({
            countryCode: r.countryCode,
            label: r.label || undefined,
            cells: Object.fromEntries(Object.entries(r.cells).filter(([, v]) => v !== '')),
          })),
        },
        AdminStatusPageConfig,
      ),
    onSuccess: () => {
      toast.success('Availability matrix saved');
      matrixDraft = null;
      invalidate();
    },
    onError: (e) => toast.error(apiErrorMessage(e)),
  }));

  // --- config fetches (lib/configFetchHealth.ts) -----------------------------

  const fetchHealth = $derived(page.data?.configFetch);
  let thresholdsDraft = $state<AdminConfigFetchThresholds | null>(null);
  const thresholds = $derived(thresholdsDraft ?? fetchHealth?.thresholds ?? null);

  function setThreshold(field: keyof AdminConfigFetchThresholds, raw: string) {
    if (!thresholds) return;
    thresholdsDraft = { ...thresholds, [field]: Number(raw) };
  }

  const saveThresholds = createMutation(() => ({
    mutationFn: () =>
      apiClient.patch(
        '/api/v1/admin/status/page',
        { configFetch: thresholds },
        AdminStatusPageConfig,
      ),
    onSuccess: () => {
      toast.success('Thresholds saved');
      thresholdsDraft = null;
      invalidate();
    },
    onError: (e) => toast.error(apiErrorMessage(e)),
  }));

  const FETCH_STATE_STYLES: Record<string, string> = {
    ok: 'bg-primary/10 text-primary',
    degraded: 'bg-amber-500/10 text-amber-600 dark:text-amber-400',
    outage: 'bg-destructive/10 text-destructive',
    unknown: 'bg-muted text-muted-foreground',
  };

  function failedPct(requests: number, failures: number): string {
    return requests > 0 ? `${Math.round((failures * 100) / requests)}%` : '-';
  }

  function fmt(ms: number): string {
    return new Date(ms).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
  }

  const SEVERITY_STYLES: Record<StatusIncident['severity'], string> = {
    outage: 'bg-destructive/10 text-destructive',
    degraded: 'bg-amber-500/10 text-amber-600 dark:text-amber-400',
    maintenance: 'bg-muted text-muted-foreground',
  };
</script>

<AdminLayout>
  <div class="space-y-8">
    <div>
      <h1 class="text-2xl font-bold">Status page</h1>
      <p class="text-sm text-muted-foreground">
        The operator half of the public <code>/status</code> page: publish incidents, curate the censorship-availability
        matrix. Changes go live immediately.
      </p>
    </div>

    <!-- Config fetches: computed from the config routes' answers. -->
    <Card>
      <CardHeader>
        <CardTitle>Config fetches</CardTitle>
        <CardDescription>
          Whether members' apps get their configuration: the answers of the subscription route and
          the copy view over the window. A 5xx is a failure (an app that cannot speak the node's
          protocol excepted), a 4xx is not counted. Successes are sampled (one in
          {fetchHealth?.sampleEvery ?? 8}), so the request counts are estimates. /status shows the
          state only, never a count: Degraded or Outage, overall and per location, and nothing when
          there are too few requests to judge. It clears by itself once the window is clean; no
          incident is opened.
        </CardDescription>
      </CardHeader>
      <CardContent class="space-y-4">
        {#if page.isPending}
          <Skeleton class="h-24 w-full" />
        {:else if fetchHealth && thresholds}
          <div class="flex flex-wrap items-center gap-3 text-sm">
            <span
              class="rounded px-2 py-0.5 text-xs font-medium {FETCH_STATE_STYLES[
                fetchHealth.state
              ]}"
            >
              {fetchHealth.state}
            </span>
            <span>
              ~{fetchHealth.requests} requests, {fetchHealth.failures} failed ({failedPct(
                fetchHealth.requests,
                fetchHealth.failures,
              )}) in the last {fetchHealth.thresholds.windowMinutes} min
            </span>
          </div>
          {#if fetchHealth.locations.length > 0}
            <ul class="divide-y divide-border rounded-md border border-border text-sm">
              {#each fetchHealth.locations as loc (loc.code)}
                <li class="flex flex-wrap items-center gap-3 px-3 py-2">
                  <span class="font-medium">{loc.label}</span>
                  <span class="font-mono text-xs text-muted-foreground">{loc.code}</span>
                  <span
                    class="rounded px-2 py-0.5 text-xs font-medium {FETCH_STATE_STYLES[loc.state]}"
                  >
                    {loc.state}
                  </span>
                  <span class="ms-auto text-muted-foreground">
                    ~{loc.requests} requests, {loc.failures} failed ({failedPct(
                      loc.requests,
                      loc.failures,
                    )})
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
          <form
            class="grid gap-3 sm:grid-cols-4"
            onsubmit={(e) => {
              e.preventDefault();
              saveThresholds.mutate();
            }}
          >
            <div class="space-y-1">
              <Label for="cf-degraded">Degraded from (% failed)</Label>
              <Input
                id="cf-degraded"
                type="number"
                min="1"
                max="100"
                value={thresholds.degradedPct}
                oninput={(e) => setThreshold('degradedPct', e.currentTarget.value)}
              />
            </div>
            <div class="space-y-1">
              <Label for="cf-outage">Outage from (% failed)</Label>
              <Input
                id="cf-outage"
                type="number"
                min="1"
                max="100"
                value={thresholds.outagePct}
                oninput={(e) => setThreshold('outagePct', e.currentTarget.value)}
              />
            </div>
            <div class="space-y-1">
              <Label for="cf-min">Fewest requests to judge</Label>
              <Input
                id="cf-min"
                type="number"
                min="1"
                value={thresholds.minRequests}
                oninput={(e) => setThreshold('minRequests', e.currentTarget.value)}
              />
            </div>
            <div class="space-y-1">
              <Label for="cf-window">Window (minutes, 5 to 60)</Label>
              <Input
                id="cf-window"
                type="number"
                min="5"
                max="60"
                value={thresholds.windowMinutes}
                oninput={(e) => setThreshold('windowMinutes', e.currentTarget.value)}
              />
            </div>
            <div class="sm:col-span-4">
              <Button
                size="sm"
                type="submit"
                disabled={thresholdsDraft === null || saveThresholds.isPending}
              >
                Save thresholds
              </Button>
            </div>
          </form>
        {/if}
      </CardContent>
    </Card>

    <!-- Incidents -->
    <Card>
      <CardHeader>
        <div class="flex items-center justify-between gap-4">
          <div>
            <CardTitle>Incidents</CardTitle>
            <CardDescription>
              Published on /status while open, and for 30 days after resolution.
            </CardDescription>
          </div>
          <Button size="sm" onclick={openCreate} disabled={editor !== null}>New incident</Button>
        </div>
      </CardHeader>
      <CardContent class="space-y-4">
        {#if editor}
          <form
            class="space-y-3 rounded-md border border-border p-4"
            onsubmit={(e) => {
              e.preventDefault();
              if (editor) saveIncident.mutate(editor);
            }}
          >
            <div class="grid gap-3 sm:grid-cols-2">
              <div class="space-y-1.5">
                <Label for="inc-title">Title</Label>
                <Input id="inc-title" bind:value={editor.title} maxlength={120} required />
              </div>
              <div class="space-y-1.5">
                <Label>Severity</Label>
                <Select.Root
                  type="single"
                  value={editor.severity}
                  onValueChange={(v) => {
                    if (editor) editor.severity = v as StatusIncident['severity'];
                  }}
                >
                  <Select.Trigger>{editor.severity}</Select.Trigger>
                  <Select.Content>
                    <Select.Item value="degraded">degraded</Select.Item>
                    <Select.Item value="outage">outage</Select.Item>
                    <Select.Item value="maintenance">maintenance</Select.Item>
                  </Select.Content>
                </Select.Root>
              </div>
              <div class="space-y-1.5">
                <Label for="inc-started">Started</Label>
                <Input
                  id="inc-started"
                  type="datetime-local"
                  bind:value={editor.startedAtLocal}
                  required
                />
              </div>
              <div class="space-y-1.5">
                <Label for="inc-locs">Locations (comma-separated codes; empty = global)</Label>
                <Input id="inc-locs" bind:value={editor.locationCodes} placeholder="MCI, AMS" />
              </div>
            </div>
            <div class="space-y-1.5">
              <Label for="inc-body">Details (optional)</Label>
              <textarea
                id="inc-body"
                class="min-h-20 w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
                bind:value={editor.body}
                maxlength={2000}></textarea>
            </div>
            <div class="flex gap-2">
              <Button type="submit" size="sm" disabled={saveIncident.isPending}>
                {editor.id ? 'Save changes' : 'Publish incident'}
              </Button>
              <Button type="button" size="sm" variant="ghost" onclick={() => (editor = null)}>
                Cancel
              </Button>
            </div>
          </form>
        {/if}

        {#if incidents.isPending}
          <div class="space-y-2">
            {#each Array(3) as _, i (i)}<Skeleton class="h-10 w-full" />{/each}
          </div>
        {:else if incidents.isError || (incidents.data?.incidents ?? []).length === 0}
          <AdminListState
            error={incidents.isError ? incidents.error : undefined}
            onRetry={() => void incidents.refetch()}
            emptyText={incidents.isError ? undefined : 'No incidents published yet.'}
          />
        {:else}
          <ul class="divide-y divide-border">
            {#each incidents.data?.incidents ?? [] as i (i.id)}
              <li class="flex flex-wrap items-center gap-x-3 gap-y-1 py-3">
                <span
                  class="rounded-full px-2 py-0.5 text-xs font-medium {SEVERITY_STYLES[i.severity]}"
                >
                  {i.severity}
                </span>
                <span class="font-medium">{i.title}</span>
                {#if i.locationCodes.length > 0}
                  <span class="font-mono text-xs text-muted-foreground">
                    {i.locationCodes.join(', ')}
                  </span>
                {:else}
                  <span class="text-xs text-muted-foreground">global</span>
                {/if}
                <span class="text-xs text-muted-foreground">
                  {fmt(i.startedAt)} → {i.resolvedAt ? fmt(i.resolvedAt) : 'ongoing'}
                </span>
                <span class="ms-auto flex gap-1">
                  {#if i.resolvedAt}
                    <Button
                      size="sm"
                      variant="ghost"
                      onclick={() => resolveIncident.mutate({ id: i.id, resolve: false })}
                    >
                      Re-open
                    </Button>
                  {:else}
                    <Button
                      size="sm"
                      variant="ghost"
                      onclick={() => resolveIncident.mutate({ id: i.id, resolve: true })}
                    >
                      Resolve
                    </Button>
                  {/if}
                  <Button size="sm" variant="ghost" onclick={() => openEdit(i)}>Edit</Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    class="text-destructive"
                    onclick={() => {
                      if (confirm(`Delete incident "${i.title}"?`)) deleteIncident.mutate(i.id);
                    }}
                  >
                    Delete
                  </Button>
                </span>
              </li>
            {/each}
          </ul>
        {/if}
      </CardContent>
    </Card>

    <!-- Censorship matrix -->
    <Card>
      <CardHeader>
        <CardTitle>Censorship availability matrix</CardTitle>
        <CardDescription>
          Per-country availability of each connection mode, as judged by the operator (user reports,
          community signal). Shown on /status as country × mode, for the countries on the
          censored-country list (<Link
            href={edgesPaths.settings({ group: 'countries' })}
            class="underline underline-offset-2"
          >
            Settings, Countries
          </Link>); a country with no cell and no label is left off the page. In a listed country,
          the connection mode suggested to a member follows this matrix.
        </CardDescription>
      </CardHeader>
      <CardContent class="space-y-4">
        {#if page.isPending}
          <Skeleton class="h-32 w-full" />
        {:else}
          <div class="space-y-2">
            <div
              style={matrixGridStyle}
              class="grid items-center gap-2 text-xs font-medium text-muted-foreground"
            >
              <span>Country</span>
              <span>Label (optional)</span>
              {#each MODES as m (m)}
                <span class="text-center" title={m}>{columnLabel(m)}</span>
              {/each}
            </div>
            {#if matrixRows().length === 0}
              <p class="text-sm text-muted-foreground">
                No country is on the censored-country list.
              </p>
            {/if}
            {#each matrixRows() as row, idx (row.countryCode)}
              <div style={matrixGridStyle} class="grid items-center gap-2">
                <span class="text-sm">
                  <span class="font-mono text-xs text-muted-foreground">{row.countryCode}</span>
                  {countryName(row.countryCode, 'en')}
                </span>
                <Input
                  value={row.label}
                  oninput={(e) => {
                    const rows = matrixRows();
                    rows[idx] = { ...rows[idx]!, label: e.currentTarget.value };
                    setMatrix(rows);
                  }}
                  placeholder={countryName(row.countryCode, 'en')}
                />
                {#each MODES as m (m)}
                  <Select.Root
                    type="single"
                    value={row.cells[m] || 'unset'}
                    onValueChange={(v) => setMatrixCell(idx, m, v === 'unset' ? '' : v)}
                  >
                    <Select.Trigger class="w-full text-xs">
                      {row.cells[m] || '—'}
                    </Select.Trigger>
                    <Select.Content>
                      <Select.Item value="unset">—</Select.Item>
                      <Select.Item value="available">available</Select.Item>
                      <Select.Item value="partial">partial</Select.Item>
                      <Select.Item value="blocked">blocked</Select.Item>
                    </Select.Content>
                  </Select.Root>
                {/each}
              </div>
            {/each}
          </div>
          <div class="flex gap-2">
            <Button
              size="sm"
              onclick={() => saveMatrix.mutate()}
              disabled={matrixDraft === null || saveMatrix.isPending}
            >
              Save matrix
            </Button>
          </div>
        {/if}
      </CardContent>
    </Card>

    <!-- Load bands: derived, nothing to set. -->
    <Card>
      <CardHeader>
        <CardTitle>Load bands</CardTitle>
        <CardDescription>
          Each location's band is its servers' CPU load: the 5-minute load average of its online
          nodes divided by their cores. Not busy below 70%, Busy from 70%, Crowded from 90%. A
          location whose nodes report no CPU load shows no band.
        </CardDescription>
      </CardHeader>
    </Card>
  </div>
</AdminLayout>
