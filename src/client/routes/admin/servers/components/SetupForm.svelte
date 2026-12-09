<script lang="ts">
  /**
   * "Set up this backend" (docs/servers.md "Setting up a backend"): the profile
   * name, the modes the backend serves (a table, pre-filled with the four
   * defaults: each a connection mode, a group name, a shape and, for REALITY,
   * the server-name family whose target and names its transport carries), and
   * the DNS account and the one of its zones WebSocket nodes get their origin
   * names in (./OriginDnsFields.svelte, shared with Set up FCP). One press;
   * the sheet then shows the run as it goes. A backend that already has nodes
   * or addresses is adopted after a typed confirmation. Nothing here
   * is a secret: keys are made on the way and kept nowhere.
   *
   * On a backend FCP already writes (`setup.established`) the same sheet
   * CHANGES the setup (docs/servers.md "Changing a backend's setup"): it opens
   * filled in with the current one, the profile and every mode already set up
   * stay as they are (nodes and members rely on them), a mode can be added and
   * the zone for origin names picked, and what the change does is said before
   * it runs (../lib/setupChange.ts).
   *
   * The form itself, shared by the setup sheet (./SetupSheet.svelte) and the
   * last step of Add a backend (./AddBackendDialog.svelte). While changes from
   * here are off it says so on one line with a button that turns them on
   * (./ChangesConsent.svelte), so Set up is never out of reach.
   *
   * Props:
   *   slug, setup (the current view), accounts (the DNS accounts, switched-on first)
   *   active: boolean          shown: (re)filled in with the current setup when it turns true
   *   actions?: boolean        draw its own Close + Set up buttons (default true)
   *   onClose?: () => void     the Close button
   *   ready?: boolean          (bindable, read-only) a press would send something now
   *   busy?: boolean           (bindable, read-only) a send is under way
   *
   * `request()` is the Set up / Change setup press, for a caller that draws
   * its own button (Add a backend).
   */
  import { untrack } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import { invalidateServers, serverSummaryQuery, startSetup } from '@client/lib/serversApi';
  import { familiesQuery } from '@client/lib/sniApi';
  import {
    DEFAULT_MODE_SETUP,
    MODE_SHAPES,
    type ModeSetupInput,
    type BackendSetupView,
  } from '../../../../../shared/contracts/servers';
  import ConfirmDialog from '../../edges/components/ConfirmDialog.svelte';
  import type { ZoneChoice } from '../../edges/forms/zones';
  import StatusDot from '../../edges/simple/StatusDot.svelte';
  import ChangesConsent from './ChangesConsent.svelte';
  import OriginDnsFields from './OriginDnsFields.svelte';
  import { codeOf } from '../lib/run';
  import {
    setUpSlugs,
    setupChangeWords,
    setupInputOf,
    type OriginAccount,
  } from '../lib/setupChange';
  import { serverErrorWords, setupWords, shapeWords } from '../lib/words';

  interface Props {
    slug: string;
    setup: BackendSetupView | null;
    accounts: OriginAccount[];
    active: boolean;
    actions?: boolean;
    onClose?: () => void;
    ready?: boolean;
    busy?: boolean;
  }
  let {
    slug,
    setup,
    accounts,
    active,
    actions = true,
    onClose,
    ready = $bindable(false),
    busy = $bindable(false),
  }: Props = $props();
  const summary = serverSummaryQuery();
  const manageOn = $derived(summary.data?.config['manage.enabled'] ?? false);
  const qc = useQueryClient();
  const uid = $props.id();
  const catalog = adminConnectionModesQuery();
  const families = familiesQuery();

  /** A mode row; `kept` = already set up, so sent back exactly as it is and not shown for editing. */
  type Row = ModeSetupInput & { key: number; kept: boolean };
  let seq = 0;
  const rowOf = (m: ModeSetupInput, kept = false): Row => ({
    ...m,
    ws: m.ws ? { ...m.ws } : undefined,
    hysteria: m.hysteria ? { ...m.hysteria } : undefined,
    key: seq++,
    kept,
  });

  let profileName = $state('FreeSocks-Config');
  let rows = $state<Row[]>(DEFAULT_MODE_SETUP.map((m) => rowOf(m)));
  let originAccountId = $state('');
  let originZoneId = $state('');
  let adoptOpen = $state(false);
  let changeOpen = $state(false);

  // A backend FCP writes is changed, never set up afresh.
  let changing = $derived(setup?.established ?? false);
  // The backend the form was filled in for: never sent to another one.
  let filledFor = $state<string | null>(null);
  // Opened (or opened on another backend): filled in with the current setup (a
  // failed one too), else the defaults.
  $effect(() => {
    if (!active) return;
    const forSlug = slug;
    untrack(() => {
      filledFor = forSlug;
      const current = setupInputOf(setup);
      const setUp = setUpSlugs(setup);
      profileName = current?.profileName ?? 'FreeSocks-Config';
      rows = current
        ? current.modes.map((m) => rowOf(m, changing && setUp.has(m.slug)))
        : DEFAULT_MODE_SETUP.map((m) => rowOf(m));
      originAccountId = current?.originDns?.accountId ?? '';
      originZoneId = current?.originDns?.zoneId ?? '';
    });
  });
  // The zones listed for the picked account (./OriginDnsFields.svelte), for the change's words.
  let zones = $state<ZoneChoice[]>([]);

  let changeWords = $derived(
    changing && setup
      ? setupChangeWords(
          setup,
          {
            modes: rows.map(({ key: _k, kept: _p, ...m }) => m),
            origin: originAccountId ? { accountId: originAccountId, zoneId: originZoneId } : null,
          },
          zones,
        )
      : null,
  );

  const shapeKey = (s: { transport: string; fronting: string }) => `${s.transport}/${s.fronting}`;
  const isReality = (r: Row) =>
    r.shape.transport === 'reality' || r.shape.transport === 'xhttp-reality';
  const knownModes = $derived(catalog.data?.modes ?? []);
  const familyRows = $derived((families.data?.families ?? []).filter((f) => f.enabled));
  // A saved setup names its SNI list by the slug the list had then, and a
  // rename moves the slug. The old one still resolves, so the row keeps it
  // (re-sending it changes nothing); these find the list it names now.
  const listOf = (slug: string | undefined) =>
    (families.data?.families ?? []).find(
      (f) => f.slug === slug || (!!slug && f.formerSlugs.includes(slug)),
    );
  const optionSlug = (f: { slug: string; formerSlugs: string[] }, picked: string | undefined) =>
    picked && f.formerSlugs.includes(picked) ? picked : f.slug;

  function setShape(r: Row, key: string) {
    const s = MODE_SHAPES.find((m) => shapeKey(m) === key);
    if (!s) return;
    r.shape = { ...s };
    if (s.transport === 'ws') {
      r.familySlug = undefined;
      r.ws ??= { path: '/ws', port: 8443 };
    } else r.ws = undefined;
    if (s.transport === 'hysteria') {
      r.familySlug = undefined;
      r.hysteria ??= { serverName: '', salamander: false };
    } else r.hysteria = undefined;
  }
  function addRow() {
    rows = [
      ...rows,
      rowOf({
        slug: '',
        name: '',
        shape: { transport: 'reality', fronting: 'edge-l4' },
        acceptProxyProtocol: false,
      }),
    ];
  }
  const removeRow = (key: number) => (rows = rows.filter((r) => r.key !== key));

  function input(adopt: boolean) {
    return {
      profileName: profileName.trim(),
      modes: rows.map(({ key: _k, kept: _p, ...m }) => ({
        ...m,
        slug: m.slug.trim(),
        name: m.name.trim(),
        familySlug: isReality(m as Row) ? m.familySlug || undefined : undefined,
        ws: m.shape.transport === 'ws' ? m.ws : undefined,
        hysteria:
          m.shape.transport === 'hysteria' && m.hysteria
            ? {
                serverName: m.hysteria.serverName.trim().toLowerCase(),
                salamander: m.hysteria.salamander,
              }
            : undefined,
      })),
      originDns: originAccountId ? { accountId: originAccountId, zoneId: originZoneId } : null,
      adopt,
    };
  }

  /** What is wrong with the form before anything is sent, in words, or null. */
  function formProblem(): string | null {
    if (rows.length === 0) return 'Keep at least one mode.';
    for (const r of rows)
      if (isReality(r) && !r.familySlug)
        return `Pick an SNI list for ${r.name || r.slug || 'each REALITY mode'}.`;
      else if (r.shape.transport === 'hysteria' && !r.hysteria?.serverName.trim())
        return `Give ${r.name || r.slug || 'each Hysteria mode'} the SNI its certificate is for.`;
    if (originAccountId && !originZoneId)
      return 'Pick the zone for node hostnames, or no managed zone.';
    return null;
  }

  /** A change is said in words first (the confirmation), then sent. */
  function askChange() {
    const problem = formProblem();
    if (problem) toast.error(problem);
    else if (changeWords?.changed) changeOpen = true;
  }

  async function submit(adopt = false) {
    if (!manageOn) return;
    if (filledFor !== slug) {
      toast.error('The backend changed. Close this and open it again.');
      return;
    }
    const problem = formProblem();
    if (problem) {
      toast.error(problem);
      return;
    }
    const done = changing ? (changeWords?.done ?? '') : '';
    busy = true;
    try {
      await startSetup(slug, input(adopt));
      if (done) toast.success(done);
    } catch (e) {
      const code = codeOf(e);
      if (code === 'servers.adopt_required' && !adopt) adoptOpen = true;
      else toast.error(serverErrorWords(code));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }

  let running = $derived(setup?.running ?? false);
  // The form shows while the backend is not set up (or a set-up one is changed).
  let showForm = $derived(changing || !setup?.exists || setup.state !== 'ready');
  $effect(() => {
    ready = showForm && manageOn && !busy && !running && (!changing || !!changeWords?.changed);
  });

  /** The Set up (or Change setup) press. */
  export function request() {
    if (!manageOn) return;
    if (changing) askChange();
    else void submit();
  }
  let status = $derived(setup ? setupWords(setup) : null);
  let currentAccountName = $derived(
    accounts.find((a) => a.id === setup?.originDns?.accountId)?.name ?? null,
  );
  const familyState: Record<string, string> = {
    none: '',
    bound: 'SNI list bound',
    unbound: 'SNI list not bound yet',
    target_mismatch: 'SNI list checks another site',
  };
</script>

<div class="space-y-6">
  {#if showForm}<ChangesConsent />{/if}
  {#if setup?.exists}
    <p class="flex items-center gap-2 text-sm" role="status">
      <StatusDot
        dot={setup.state === 'ready' ? 'green' : setup.state === 'failed' ? 'red' : 'amber'}
      />
      {status ?? (setup.adopted ? 'The backend is adopted and set up.' : 'The backend is set up.')}
      {#if setup.step && running}<span class="text-muted-foreground">({setup.step})</span>{/if}
    </p>
    {#if setup.modes.length > 0}
      <ul class="text-muted-foreground space-y-1 text-sm">
        {#each setup.modes as m (m.slug)}
          <!-- One string, so no line break in the markup puts a space before a comma. -->
          {@const plain = [
            shapeWords(m.shape),
            m.transport ? `port ${m.transport.port}` : null,
            m.familySlug ? `SNIs from ${listOf(m.familySlug)?.slug ?? m.familySlug}` : null,
            m.group.renamedFrom ? `renamed from ${m.group.renamedFrom}` : null,
          ]
            .filter(Boolean)
            .join(', ')}
          {@const warnings = [
            m.placement !== 'bound' ? 'mode not bound' : null,
            m.family === 'unbound' || m.family === 'target_mismatch' ? familyState[m.family] : null,
          ].filter(Boolean)}
          <li>
            <span class="text-foreground font-medium">{m.name}</span>: {plain}{#each warnings as w (w)},
              <span class="text-amber-700 dark:text-amber-300">{w}</span>{/each}
          </li>
        {/each}
        {#if setup.originDns}
          <li>
            Node hostnames under {setup.originDns.zoneName}{currentAccountName
              ? `, through ${currentAccountName}`
              : ''}.
          </li>
        {/if}
      </ul>
    {/if}
  {/if}

  {#if showForm}
    <form
      class="space-y-4"
      onsubmit={(e) => {
        e.preventDefault();
        if (changing) askChange();
        else void submit();
      }}
    >
      {#if changing}
        <p class="text-sm">
          Profile <span class="font-medium">{profileName}</span> stays as it is.
        </p>
      {:else}
        <div class="space-y-1.5">
          <Label for={`${uid}-profile`}>Profile name</Label>
          <Input id={`${uid}-profile`} bind:value={profileName} autocomplete="off" />
        </div>
      {/if}

      <fieldset class="space-y-3">
        <legend class="text-sm font-medium">{changing ? 'New modes' : 'Modes'}</legend>
        <p class="text-muted-foreground text-xs">
          {#if changing}
            A new mode needs its transport in the profile first. Add it with Add a transport on a
            node's page, then set up the mode here to give it a group and placement.
          {:else}
            One transport per mode, and one mode per node. Members reach a direct node at its own
            address and a fronted node through its addresses. REALITY modes take their site and SNIs
            from an SNI list under Advanced, Server names.
          {/if}
        </p>
        <div class="space-y-3">
          {#each rows.filter((x) => !x.kept) as r (r.key)}
            <div class="bg-card space-y-2 rounded-md border p-3">
              <div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <div class="space-y-1">
                  <Label for={`${uid}-slug-${r.key}`} class="text-xs">Connection mode</Label>
                  <select
                    id={`${uid}-slug-${r.key}`}
                    class="bg-background w-full rounded-md border px-2 py-1.5 text-sm"
                    bind:value={r.slug}
                  >
                    <option value="">Pick a mode</option>
                    {#each knownModes as m (m.id)}
                      <option value={m.id}>{m.label ?? m.id}{m.enabled ? '' : ' (off)'}</option>
                    {/each}
                  </select>
                </div>
                <div class="space-y-1">
                  <Label for={`${uid}-name-${r.key}`} class="text-xs">
                    Group name on the backend
                  </Label>
                  <Input
                    id={`${uid}-name-${r.key}`}
                    bind:value={r.name}
                    autocomplete="off"
                    spellcheck={false}
                  />
                </div>
                <div class="space-y-1">
                  <Label for={`${uid}-shape-${r.key}`} class="text-xs">Shape</Label>
                  <select
                    id={`${uid}-shape-${r.key}`}
                    class="bg-background w-full rounded-md border px-2 py-1.5 text-sm"
                    value={shapeKey(r.shape)}
                    onchange={(e) => setShape(r, (e.currentTarget as HTMLSelectElement).value)}
                  >
                    {#each MODE_SHAPES as s (shapeKey(s))}
                      <option value={shapeKey(s)}>{shapeWords(s)}</option>
                    {/each}
                  </select>
                </div>
              </div>
              <div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {#if isReality(r)}
                  <div class="space-y-1 sm:col-span-2">
                    <Label for={`${uid}-fam-${r.key}`} class="text-xs">SNI list</Label>
                    <select
                      id={`${uid}-fam-${r.key}`}
                      class="bg-background w-full rounded-md border px-2 py-1.5 text-sm"
                      bind:value={r.familySlug}
                    >
                      <option value={undefined}>Pick an SNI list</option>
                      {#each familyRows as f (f.slug)}
                        <option value={optionSlug(f, r.familySlug)}>
                          {f.label} ({f.target.address}, {f.counts.ready} usable)
                        </option>
                      {/each}
                    </select>
                    {#if familyRows.length === 0}
                      <p class="text-xs text-amber-700 dark:text-amber-300">
                        No SNI list yet. Add one under Advanced, Server names, and let its SNIs pass
                        their check.
                      </p>
                    {/if}
                  </div>
                  {#if r.shape.fronting === 'edge-l4'}
                    <div class="flex items-center gap-2 self-end pb-1.5">
                      <Switch id={`${uid}-pp-${r.key}`} bind:checked={r.acceptProxyProtocol} />
                      <Label for={`${uid}-pp-${r.key}`} class="text-xs font-normal">
                        Addresses send PROXY protocol
                      </Label>
                    </div>
                  {/if}
                {:else if r.hysteria}
                  <div class="space-y-1 sm:col-span-2">
                    <Label for={`${uid}-sni-${r.key}`} class="text-xs">Certificate SNI</Label>
                    <Input
                      id={`${uid}-sni-${r.key}`}
                      bind:value={r.hysteria.serverName}
                      placeholder="quic.example"
                      autocomplete="off"
                      spellcheck={false}
                    />
                  </div>
                  <div class="flex items-center gap-2 self-end pb-1.5">
                    <Switch id={`${uid}-obfs-${r.key}`} bind:checked={r.hysteria.salamander} />
                    <Label for={`${uid}-obfs-${r.key}`} class="text-xs font-normal">
                      Salamander
                    </Label>
                  </div>
                {:else if r.ws}
                  <div class="space-y-1">
                    <Label for={`${uid}-path-${r.key}`} class="text-xs">Path</Label>
                    <Input id={`${uid}-path-${r.key}`} bind:value={r.ws.path} autocomplete="off" />
                  </div>
                  <div class="space-y-1">
                    <Label for={`${uid}-port-${r.key}`} class="text-xs">Loopback port</Label>
                    <Input
                      id={`${uid}-port-${r.key}`}
                      type="number"
                      bind:value={r.ws.port}
                      autocomplete="off"
                    />
                  </div>
                {/if}
                <div class="flex justify-end self-end">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    class="text-destructive"
                    aria-label={`Remove ${r.name || 'this mode'}`}
                    onclick={() => removeRow(r.key)}
                  >
                    <Trash2 class="size-4" />
                  </Button>
                </div>
              </div>
            </div>
          {/each}
        </div>
        <Button type="button" size="sm" variant="outline" onclick={addRow}>Add a mode</Button>
      </fieldset>

      <OriginDnsFields
        {accounts}
        current={setup?.originDns ?? null}
        {active}
        bind:accountId={originAccountId}
        bind:zoneId={originZoneId}
        bind:zones
      />

      {#if changeWords}
        <div class="bg-muted/40 space-y-1 rounded-md border p-3 text-sm" aria-live="polite">
          <p class="font-medium">What this changes</p>
          {#each changeWords.lines as line (line)}
            <p>{line}</p>
          {/each}
          <p class="text-muted-foreground">{changeWords.effect}</p>
        </div>
      {/if}
      {#if actions}
        <div class="flex flex-wrap justify-end gap-2">
          {#if onClose}
            <Button type="button" variant="outline" onclick={onClose}>Close</Button>
          {/if}
          <Button type="submit" disabled={!ready}>
            {changing ? 'Change setup' : 'Set up'}
          </Button>
        </div>
      {/if}
    </form>
  {:else}
    {#if actions && onClose}
      <div class="flex justify-end">
        <Button type="button" variant="outline" onclick={onClose}>Close</Button>
      </div>
    {/if}
  {/if}
</div>

<ConfirmDialog
  bind:open={changeOpen}
  title="Change this backend's setup?"
  body={changeWords ? [...changeWords.lines, changeWords.effect].join(' ') : ''}
  confirmLabel="Change setup"
  onConfirm={() => {
    changeOpen = false;
    void submit();
  }}
/>

<ConfirmDialog
  bind:open={adoptOpen}
  title="Adopt this backend?"
  body="It already has nodes or addresses. FCP becomes its writer and adopts the profile as it is, keys included. Groups from an earlier setup are renamed in place. If a group would lose a transport its members use, the setup stops. FCP's subscription templates replace the backend's, so apps take FCP's settings at their next refresh and some pick their server again once."
  typed={slug}
  confirmLabel="Adopt"
  danger
  onConfirm={() => {
    adoptOpen = false;
    void submit(true);
  }}
/>
