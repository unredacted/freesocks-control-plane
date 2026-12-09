<script lang="ts">
  /**
   * DEV ONLY (`/admin/servers/ui`; ServersSection mounts it only when
   * `import.meta.env.DEV`, so a production build leaves it out): every shared
   * Servers building block in this folder, in each of its states, on made-up
   * data. Used to check the parts side by side, in dark and light, and to take
   * screenshots of them before a page uses them.
   */
  import ArrowDownToLine from '@lucide/svelte/icons/arrow-down-to-line';
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import Cpu from '@lucide/svelte/icons/cpu';
  import History from '@lucide/svelte/icons/history';
  import Radar from '@lucide/svelte/icons/radar';
  import Radio from '@lucide/svelte/icons/radio';
  import TrendingUp from '@lucide/svelte/icons/trending-up';
  import { mode, setMode } from 'mode-watcher';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import AdvancedFold from './AdvancedFold.svelte';
  import Card from './Card.svelte';
  import CheckBars from './CheckBars.svelte';
  import Chip from './Chip.svelte';
  import CountBadge from './CountBadge.svelte';
  import EmptyState from './EmptyState.svelte';
  import Flag from './Flag.svelte';
  import { FLAG_CODES } from './flags';
  import FleetChip from './FleetChip.svelte';
  import KvRow from './KvRow.svelte';
  import LoadMeter from './LoadMeter.svelte';
  import PageHeader from './PageHeader.svelte';
  import type { CheckState, StepDialogStep } from './parts';
  import ProblemRow from './ProblemRow.svelte';
  import StatTiles from './StatTiles.svelte';
  import StatusPill from './StatusPill.svelte';
  import StepDialog from './StepDialog.svelte';
  import TimelineDay from './TimelineDay.svelte';
  import TimelineRow from './TimelineRow.svelte';

  /** "g40w3b5" = 40 passed, 3 some networks, 5 failed; n = no check. */
  function bars(pattern: string): CheckState[] {
    const MAP = { g: 'ok', w: 'warn', b: 'bad', n: 'none' } as const;
    const out: CheckState[] = [];
    for (const [, k, n] of pattern.matchAll(/([gwbn])(\d+)/g)) {
      for (let i = 0; i < Number(n); i++) out.push(MAP[k as keyof typeof MAP]);
    }
    return out;
  }

  const now = Date.now();
  let addOpen = $state(false);
  let addStep = $state('run');
  let addMode = $state('machine');
  let running = $state(false);
  let frontOpen = $state(false);
  let foldOpen = $state(true);

  const addSteps: StepDialogStep[] = [
    { id: 'serves', title: 'What it serves', summary: 'Maximum privacy · eu-1' },
    { id: 'name', title: 'Name', summary: 'sin-direct-2' },
    { id: 'run', title: 'Run', summary: 'code used 11:19' },
    { id: 'online', title: 'Online', note: 'about 4 minutes' },
  ];
  const frontSteps: StepDialogStep[] = [
    { id: 'transport', title: 'Transport', summary: 'REALITY · tcp/443' },
    { id: 'where', title: 'Where' },
    { id: 'review', title: 'Review' },
    { id: 'run', title: 'Run' },
  ];
  const order = ['serves', 'name', 'run', 'online'];
  const toggleTheme = () => setMode(mode.current === 'dark' ? 'light' : 'dark');
</script>

{#snippet section(title: string, note: string)}
  <div class="mt-10 mb-3 first:mt-0">
    <h2 class="font-display m-0 text-lg font-bold">{title}</h2>
    <p class="text-muted-foreground m-0 text-sm">{note}</p>
  </div>
{/snippet}

<div class="mx-auto max-w-[1100px] pb-24" data-slot="ui-gallery">
  <div class="mb-6 flex flex-wrap items-center gap-3">
    <h1 class="font-display m-0 text-2xl font-bold">Servers building blocks</h1>
    <span class="text-muted-foreground text-sm">Dev only. Made-up data.</span>
    <Button variant="outline" size="sm" class="ms-auto" onclick={toggleTheme}>Light / dark</Button>
  </div>

  <!-- ============================================================ header -->
  {@render section('PageHeader', "A node's own page, then a section page.")}
  <div class="bg-background rounded-xl border p-5" id="g-header">
    <PageHeader
      title="ams-front-2"
      mono
      flag="NL"
      status={{ kind: 'warn', label: 'Works, 1 warning' }}
      back={{ href: '/admin/servers/nodes', label: 'Nodes' }}
    >
      {#snippet chips()}<Chip label="Fronted" tone="accent" /><Chip
          label="WARP"
          tone="info"
        />{/snippet}
      {#snippet meta()}
        <span>Amsterdam, Netherlands</span>
        <span>Backend <b class="text-foreground font-semibold">eu-1</b></span>
        <span class="text-foreground font-mono text-xs">203.0.113.14</span>
        <span>Xray 26.7.28</span>
        <span class="inline-flex items-center gap-1.5">Load <LoadMeter level={1} /></span>
      {/snippet}
      {#snippet primary()}<Button variant="outline">Check now</Button>{/snippet}
      {#snippet menu()}
        <DropdownMenu.Item>Pause new work</DropdownMenu.Item>
        <DropdownMenu.Item>Remove the node</DropdownMenu.Item>
      {/snippet}
    </PageHeader>
    <div class="border-t pt-5">
      <PageHeader title="Nodes">
        {#snippet meta()}<span>9 online · 1,284 people</span>{/snippet}
        {#snippet primary()}
          <Button variant="outline">+ Backend</Button>
          <Button>+ Node</Button>
        {/snippet}
      </PageHeader>
    </div>
  </div>

  <!-- ========================================================= fleet chip -->
  {@render section('FleetChip', 'For the top bar: one dot per node, then the words.')}
  <div class="flex flex-wrap items-center gap-3" id="g-fleet">
    <FleetChip tones={['ok', 'ok', 'ok', 'warn']} href="/admin/servers" />
    <FleetChip tones={['ok', 'bad', 'warn', 'ok', 'ok']} />
    <FleetChip tones={['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok']} />
    <FleetChip tones={['info', 'muted']} />
    <FleetChip tones={[]} />
  </div>

  <!-- ============================================================ pills -->
  {@render section(
    'StatusPill, Chip, CountBadge',
    'A pill is health. A chip is what something is, or a filter.',
  )}
  <div class="space-y-3" id="g-pills">
    <div class="flex flex-wrap items-center gap-2">
      <StatusPill kind="ok" label="Healthy" />
      <StatusPill kind="warn" label="1 warning" />
      <StatusPill kind="bad" label="Marked blocked" />
      <StatusPill kind="info" label="Spare" />
      <StatusPill kind="busy" label="Setting up" />
      <StatusPill kind="muted" label="Retiring" />
      <StatusPill kind="warn" label="Works, 1 warning" size="lg" />
    </div>
    <div class="flex flex-wrap items-center gap-2">
      <Chip label="Fronted" tone="accent" />
      <Chip label="WARP" tone="info" />
      <Chip label="Fronted · 3" tone="accent" />
      <Chip label="Direct" />
      <Chip label="Trust first" tone="warn" />
      <span class="text-muted-foreground mx-1 text-sm">Filters:</span>
      <Chip label="All" count={9} pressed onclick={() => {}} />
      <Chip label="Action needed" count={1} tone="warn" onclick={() => {}} />
      <Chip label="Fronted" count={3} onclick={() => {}} />
    </div>
    <div class="flex flex-wrap items-center gap-2">
      <CountBadge count={3} /><CountBadge count={1} tone="warn" /><CountBadge
        count={2}
        tone="bad"
      /><CountBadge count={2031} />
    </div>
  </div>

  <!-- ============================================================ flags -->
  {@render section(
    'Flag',
    'Drawn as SVG at 18 x 12, 22 x 15 and 52 x 36. A code with no flag shows its letters.',
  )}
  <div class="space-y-3" id="g-flags">
    <div class="flex flex-wrap items-end gap-3">
      <Flag code="NL" size="lg" /><Flag code="IR" size="lg" /><Flag code="CN" size="lg" /><Flag
        code="TR"
        size="lg"
      /><Flag code="US" size="lg" /><Flag code="GB" size="lg" /><Flag code="ZZ" size="lg" />
      <Flag code="NL" size="md" /><Flag code="FI" size="md" /><Flag code="XK" size="md" />
      <Flag code="IR" /><Flag code="RU" /><Flag code="XK" />
    </div>
    <div class="flex flex-wrap gap-1.5">
      {#each FLAG_CODES as c (c)}
        <span class="text-muted-foreground inline-flex items-center gap-1 font-mono text-[11px]">
          <Flag code={c} />{c}
        </span>
      {/each}
    </div>
  </div>

  <!-- ======================================================= bars, load -->
  {@render section(
    'CheckBars, LoadMeter',
    '48 half hours, oldest at the left. Load in three steps, amber when high.',
  )}
  <div class="grid gap-4 sm:grid-cols-2" id="g-bars">
    <Card>
      <div class="space-y-3 p-4">
        <div>
          <p class="text-muted-foreground m-0 mb-1 text-xs">All passed</p>
          <CheckBars states={bars('g48')} />
        </div>
        <div>
          <p class="text-muted-foreground m-0 mb-1 text-xs">Blocked at the end</p>
          <CheckBars states={bars('g40w3b5')} />
        </div>
        <div>
          <p class="text-muted-foreground m-0 mb-1 text-xs">
            Some networks, in a table cell (16 px)
          </p>
          <CheckBars states={bars('g30w18')} height={16} />
        </div>
        <div>
          <p class="text-muted-foreground m-0 mb-1 text-xs">
            New node: only the last two half hours
          </p>
          <CheckBars states={bars('g2')} />
        </div>
        <div>
          <p class="text-muted-foreground m-0 mb-1 text-xs">Tall, with an axis</p>
          <CheckBars states={bars('g38b10')} height={34} axis />
        </div>
      </div>
    </Card>
    <Card>
      <KvRow label="Not known"><LoadMeter level={0} /></KvRow>
      <KvRow label="Low"><LoadMeter level={1} /></KvRow>
      <KvRow label="Medium"><LoadMeter fraction={0.55} /></KvRow>
      <KvRow label="High"><LoadMeter fraction={0.9} /></KvRow>
    </Card>
  </div>

  <!-- ======================================================= cards, rows -->
  {@render section(
    'Card, CardHead, ProblemRow, StatTiles, KvRow, TimelineRow',
    "A node's Overview, built from the parts.",
  )}
  <div class="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_300px]" id="g-cards">
    <div class="flex flex-col gap-4">
      <Card label="Action needed" icon={CircleAlert} count={2} countTone="warn">
        {#snippet right()}<a class="underline underline-offset-[3px]" href="#g-cards">
            All problems
          </a>{/snippet}
        <ProblemRow
          severity="warning"
          title="The CDN address is blocked in Iran"
          fact="3 of 5 networks cannot reach it since 09:40"
          since={now - 41 * 60_000}
          open
        >
          {#snippet body()}
            <p>
              Members in Iran on the WebSocket mode lose this way in. FCP replaces the address on
              its own in 12 minutes; you can do it now.
            </p>
            <div class="flex flex-wrap gap-2">
              <Button size="sm">Replace now</Button>
              <Button size="sm" variant="outline">See the checks</Button>
              <Button size="sm" variant="ghost">Not blocked</Button>
            </div>
          {/snippet}
        </ProblemRow>
        <ProblemRow
          severity="critical"
          title="Node did not answer"
          subject="sin-direct-1"
          fact="Last seen 14 min ago"
          since={now - 14 * 60_000}
        >
          {#snippet body()}<p>The backend lost it.</p>{/snippet}
        </ProblemRow>
        <ProblemRow
          severity="info"
          title="Spare address added"
          fact="198.51.100.31 in Frankfurt"
          href="#g-cards"
        />
        <ProblemRow
          severity="ok"
          title="Replaced, took 4 min"
          fact="Load balancer address"
          since={now - 3 * 3600_000}
        />
      </Card>

      <Card label="Checks" icon={Radar}>
        {#snippet right()}2 min ago <Button size="sm" variant="outline">Check now</Button>{/snippet}
        <div class="space-y-3 border-t px-[18px] py-3">
          <div>
            <p class="m-0 mb-1.5 text-sm">
              <b>REALITY</b> <span class="text-muted-foreground font-mono text-xs">tcp/443</span>
            </p>
            <CheckBars states={bars('g46w2')} height={16} />
          </div>
          <div>
            <p class="m-0 mb-1.5 text-sm">
              <b>WebSocket</b> <span class="text-muted-foreground font-mono text-xs">via CDN</span>
            </p>
            <CheckBars states={bars('g40w3b5')} height={16} />
          </div>
        </div>
        {#snippet foot()}App check connects like a member's app, every 10 min.{/snippet}
      </Card>

      <Card label="People and traffic" icon={TrendingUp}>
        {#snippet right()}24 hours{/snippet}
        <StatTiles
          stats={[
            { label: 'Online now', value: 214, sub: 'peak 388 at 19:00' },
            { label: 'Traffic today', value: '412', unit: 'GB', sub: '↓ 389 · ↑ 23' },
            { label: 'Keys on this node', value: 2031, sub: 'new today 46' },
          ]}
        />
        <div class="border-t">
          <StatTiles
            stats={[
              { label: 'Not read yet', value: null, unit: 'GB' },
              { label: 'Nodes online', value: '9', unit: 'of 9', sub: '3 fronted' },
            ]}
          />
        </div>
      </Card>
    </div>

    <div class="flex flex-col gap-4">
      <Card label="Modes it serves" icon={Radio}>
        <KvRow label="Beat censorship" strong hint="WebSocket through the CDN">
          {#snippet right()}<span class="text-foreground font-mono">1,402 keys</span>{/snippet}
        </KvRow>
        <KvRow label="Maximum privacy" strong hint="REALITY, direct">
          {#snippet right()}<span class="text-foreground font-mono">629 keys</span>{/snippet}
        </KvRow>
      </Card>
      <Card label="The machine" icon={Cpu}>
        <KvRow label="Load" keyWidth="90px"><LoadMeter level={1} /></KvRow>
        <KvRow label="Logging" keyWidth="90px">Off on the node</KvRow>
        <KvRow label="Set up by" keyWidth="90px">Node role, 3 days ago</KvRow>
      </Card>
      <Card label="Recently" icon={History}>
        <TimelineRow time="09:40" tone="warn">CDN address blocked in Iran</TimelineRow>
        <TimelineRow time="07:12" tone="info">Spare address added in Frankfurt</TimelineRow>
        <TimelineRow time="Mon">Load balancer address replaced, took 4 min</TimelineRow>
        {#snippet foot()}<a class="underline underline-offset-[3px]" href="#g-cards">
            All activity
          </a>{/snippet}
      </Card>
    </div>
  </div>

  <!-- ========================================================= timeline -->
  {@render section(
    'TimelineRow with days',
    'The Activity tab: who did it on the right; a row with details is a button.',
  )}
  <div id="g-timeline">
    <Card>
      <TimelineDay label="Today" />
      <TimelineRow time="09:40" tone="warn" by="FCP · open" onclick={() => {}}>
        <b>CDN address blocked in Iran</b>
        <span class="text-muted-foreground">3 of 5 networks</span>
      </TimelineRow>
      <TimelineRow time="07:12" tone="info" by="FCP">
        <b>Spare address added</b>
        <span class="text-muted-foreground font-mono">198.51.100.31</span> in Frankfurt
      </TimelineRow>
      <TimelineDay label="Monday" />
      <TimelineRow time="18:30" by="admin · Sam">
        <b>Encrypted twin turned on</b> for WebSocket
      </TimelineRow>
      <TimelineRow time="11:02" tone="bad" by="Node role">
        <b>Node role run failed</b> <span class="text-muted-foreground">at Check the machine</span>
      </TimelineRow>
    </Card>
  </div>

  <!-- ===================================================== empty, fold -->
  {@render section(
    'EmptyState, AdvancedFold',
    'Nothing yet: what is missing, what it unlocks, one button.',
  )}
  <div class="grid items-start gap-4 sm:grid-cols-2" id="g-empty">
    <EmptyState
      icon={ArrowDownToLine}
      title="No backend yet"
      body="Connect your Remnawave panel and FCP gives out keys from its nodes."
      action={{ label: 'Connect a backend', onclick: () => {} }}
    />
    <AdvancedFold changed={2} hint="slug, priority" bind:open={foldOpen}>
      <p class="text-muted-foreground m-0 text-sm">The fields most people never touch.</p>
    </AdvancedFold>
  </div>

  <!-- ======================================================= step dialog -->
  {@render section(
    'StepDialog',
    'A rail of steps with summaries, an optional toggle and a note; a sheet on a phone.',
  )}
  <div class="flex flex-wrap gap-2" id="g-dialog">
    <Button
      onclick={() => {
        addStep = 'run';
        running = false;
        addOpen = true;
      }}
    >
      Open Add a node (step 3)
    </Button>
    <Button
      variant="outline"
      onclick={() => {
        addStep = 'online';
        running = true;
        addOpen = true;
      }}
    >
      Open Add a node (running)
    </Button>
    <Button variant="outline" onclick={() => (frontOpen = true)}>Open Front a node</Button>
  </div>
</div>

<StepDialog
  bind:open={addOpen}
  title="New node"
  steps={addSteps}
  current={addStep}
  onStep={(id) => (addStep = id)}
  mode={{
    label: 'How to run it',
    options: [
      { id: 'machine', label: 'On the machine' },
      { id: 'ansible', label: 'With Ansible' },
    ],
    value: addMode,
    onChange: (id) => (addMode = id),
  }}
  heading={addStep === 'online' ? 'Bringing sin-direct-2 online' : 'Run this on the server'}
  description={addStep === 'online'
    ? 'Usually 3 to 5 minutes.'
    : 'A fresh Debian 12 or 13 server with a public address. The code works once and for 30 minutes.'}
  {running}
  railNote="Nothing changes until the command runs on your server."
  onBack={addStep === 'online'
    ? undefined
    : () => (addStep = order[Math.max(0, order.indexOf(addStep) - 1)]!)}
  onContinue={() => {
    if (addStep === 'online') addOpen = false;
    else {
      addStep = 'online';
      running = true;
    }
  }}
  continueLabel={addStep === 'online' ? 'Close, keep running' : 'I ran it'}
>
  {#snippet footerNote()}{#if addStep === 'run'}Waiting for the node…{/if}{/snippet}
  {#snippet footerActions()}{#if addStep === 'online'}<Button variant="outline">
        Open the node
      </Button>{/if}{/snippet}
  {#if addStep === 'online'}
    <div class="space-y-1.5 text-sm">
      <p class="m-0"><b class="text-primary">✓</b> The node called in</p>
      <p class="m-0"><b class="text-primary">✓</b> Fetched its setup</p>
      <p class="m-0"><StatusPill kind="busy" label="App check from FCP" /></p>
      <p class="text-muted-foreground m-0">Members can get it</p>
    </div>
  {:else}
    <pre
      class="bg-well text-body m-0 rounded-lg border p-3 font-mono text-xs whitespace-pre-wrap">curl -fsSL https://fcp.example.org/install/node.sh | sudo sh -s -- FSE-7Q4K-M2XD</pre>
  {/if}
</StepDialog>

<StepDialog
  bind:open={frontOpen}
  title="Front hel-direct-1"
  steps={frontSteps}
  current="where"
  heading="Where should the address live?"
  description="Close to the node is fastest. Each card shows how censored countries see that provider today."
  railNote="Members keep the direct address until the new one passes its checks."
  onBack={() => {}}
  onContinue={() => (frontOpen = false)}
  continueLabel="Review"
>
  <div class="flex flex-col gap-2">
    {#each [['Load balancer · Stockholm', 'LB account A · 8 ms from the node'], ['Load balancer · Frankfurt', 'LB account A · 24 ms']] as [t, s], i (t)}
      <div
        class={`grid grid-cols-[minmax(0,1fr)_auto] gap-2 rounded-[10px] border p-3 ${i === 0 ? 'border-primary bg-primary/10' : 'bg-card'}`}
      >
        <span>
          <b class="block text-sm">{t}</b>
          <small class="text-muted-foreground text-xs">{s}</small>
          <span class="mt-1.5 flex items-center gap-1.5">
            <Flag code="IR" /><Flag code="RU" /><Flag code="CN" /><Flag code="TR" />
          </span>
        </span>
        <Chip label={i === 0 ? 'Fits best' : 'Fits'} tone={i === 0 ? 'accent' : 'muted'} />
      </div>
    {/each}
  </div>
</StepDialog>
