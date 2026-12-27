<script lang="ts">
  /**
   * The single, catalog-driven "set up your app" section - the merge of the old
   * SetupGuidance (per-platform recommended apps + 3-step guide) and the old
   * SubscriptionHero import chips (per-client deep-link QR). The client list is
   * DB-driven (publicConfig.clients, CMS-managed); the per-app import scheme comes
   * from a code builder keyed by the catalog's `schemeId` (buildImportLink).
   *
   * Per platform, one app is put first ("Our pick", the first recommended one;
   * on a device-limited plan the first that identifies the device) with three
   * numbered steps: install it (one button, named for where it goes), add the
   * key (one "Add to <app>" button that imports it, with "Show QR code" and
   * "Copy key" beside it; an app without an import scheme gets "Copy key" and
   * one line on where to paste it), and connect. The other recommended apps
   * sit folded under "Other apps that work", each opening to the same steps.
   * Everything technical (description, licence, source link, ease of use,
   * IPv6, the device-slot warning) is folded under "About <app>". The QR
   * carries the import link, so a phone's camera lands straight in the app.
   * Privacy mode hides the URL, so step 2 points at the raw config instead.
   *
   * On an XHTTP mode, apps the catalog marks `xhttp: false` are left out (they
   * can't connect there) and one line says why; untested apps stay. On a
   * Hysteria mode only apps marked `hysteria2: true` are offered (an app that
   * drops the certificate pin must never be suggested), and an empty platform
   * never says "use any compatible client".
   *
   * With a mirror picked (onboarding), each app gets the mirror in the format
   * it reads (the catalog's `format`, src/shared/mirrorFormats.ts): its import
   * button, QR and "Copy key" all carry it (the pass shows the plain-list
   * one). A format the mirror does not hold yet (one made before formats,
   * until its next upload) keeps the main link, and the steps say so.
   *
   * Only apps that refresh the subscription by themselves (catalog
   * `autoRefresh: 'on'`) are recommended: FCP retires blocked servers, and an
   * app that never refetches keeps trying the dead ones. The rest sit in a
   * collapsed "Not recommended" group, by reason, each with the operator's
   * wording or the translated default (src/shared/clientRecommendation.ts),
   * each app a folded row with the same steps. That is said once, in the
   * intro, not as a tag on every app. The group opens by itself when nothing
   * is recommended for the platform. A raw-config mode has no subscription to
   * refresh, so it skips the split.
   *
   * An iPhone installs from the App Store only, and some countries' stores lack
   * some apps (the catalog's `appStoreMissing`). With the member's `country`
   * known, those apps leave the lists above for a folded group that says so.
   * When that store has none of them, every app stays where it is (the member
   * may already have one, or an Apple Account of another country) and a note
   * above them says how to install one.
   *
   * App names are proper nouns (not translated); the structural copy is i18n'd.
   */
  import { getLocale, t, type MessageKey } from '../lib/i18n/index.svelte';
  import Copy from '@lucide/svelte/icons/copy';
  import Check from '@lucide/svelte/icons/check';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import QrCodeIcon from '@lucide/svelte/icons/qr-code';
  import QrCode from './QrCode.svelte';
  import { configQuery } from '../lib/queries';
  import { backendEntry } from '../lib/backends';
  import { buildImportLink, IMPORT_PROFILE_NAME } from '../lib/appLinks';
  import { mirrorFormatPath, mirrorFormatsOf, type MirrorFormat } from '../../shared/mirrorFormats';
  import { copyText } from '../lib/utils';
  import { toast } from 'svelte-sonner';
  import { installKind } from '../lib/installKind';
  import { installLinks } from '../../shared/installUrls';
  import { missingFromStore } from '../../shared/appStores';
  import { countryName } from '../lib/countries';
  import { detectClientPlatform, type PlatformKey } from '../lib/platform';
  import { isXhttpMode } from '../lib/connectionMode';
  import { appFitsMode, isHysteriaMode } from '../../shared/hysteriaModes';
  import {
    NOT_RECOMMENDED_REASONS,
    notRecommendedReason,
    type ClientGuidanceField,
    type NotRecommendedReason,
  } from '../../shared/clientRecommendation';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';

  interface Props {
    backend?: string;
    /** The FCP-fronted subscription URL. Absent in rawConfig mode / before a key
     *  exists → we show install + manual-import guidance, no deep-link buttons. */
    subscriptionUrl?: string;
    /** A rawConfig-delivery mode hides the auto-updating link → deliver the raw
     *  config below, so step 2 says "enter the configuration below" instead of
     *  "paste your link". */
    rawConfigFirst?: boolean;
    /** The mirror the member picked (onboarding): each app imports it in its
     *  own format, among those it holds. Absent, or the key's own link: every
     *  app imports `subscriptionUrl`. */
    mirror?: { publicUrl: string; formats?: readonly string[] } | null;
    /** True when the member's plan enforces a device limit (tier opts in AND the
     *  global toggle is on). Only then do we split apps by HWID support + show
     *  the HWID note; otherwise the device-limit concept is irrelevant and hidden. */
    deviceLimited?: boolean;
    /** The member's effective connection mode. On an XHTTP mode the apps that
     *  can't use XHTTP are left out. */
    modeId?: string;
    /** Where the member is (lib/mirrorSuggestion.ts `memberCountry`): which
     *  App Store their iPhone uses. Null = unknown, nothing is left out. */
    country?: string | null;
  }
  let {
    backend = 'remnawave',
    subscriptionUrl,
    mirror = null,
    rawConfigFirst = false,
    deviceLimited = false,
    modeId,
    country = null,
  }: Props = $props();

  const config = configQuery();

  const PLATFORMS: { key: PlatformKey; labelKey: MessageKey }[] = [
    { key: 'android', labelKey: 'setup.android' },
    { key: 'ios', labelKey: 'setup.ios' },
    { key: 'windows', labelKey: 'setup.windows' },
    { key: 'desktop', labelKey: 'setup.desktop' },
  ];
  // Preselect the visitor's own platform (UA-detected) so nobody lands on the
  // wrong instructions; tabs remain free to change.
  let active = $state<PlatformKey>(detectClientPlatform());

  // Catalog for this backend (already enabled + priority-sorted server-side).
  let clients = $derived(
    (config.data?.clients ?? []).filter((c) => (c.backends as string[]).includes(backend)),
  );
  let platformClients = $derived(clients.filter((c) => c.platforms.includes(active)));
  // On an XHTTP mode only `xhttp: false` goes (untested apps stay visible); on
  // a Hysteria mode only `hysteria2: true` stays (src/shared/hysteriaModes.ts).
  let currentClients = $derived(platformClients.filter((c) => appFitsMode(c, modeId)));
  // Apps this member's App Store does not carry (iPhone only).
  let missingClients = $derived(currentClients.filter((c) => missingFromStore(c, active, country)));
  let noneInStore = $derived(
    missingClients.length > 0 && missingClients.length === currentClients.length,
  );
  let storeClients = $derived(
    noneInStore ? currentClients : currentClients.filter((c) => !missingClients.includes(c)),
  );
  let appNames = $derived(
    new Intl.ListFormat(getLocale(), { type: 'disjunction' }).format(
      currentClients.map((c) => c.name),
    ),
  );
  let storeCountry = $derived(country ? countryName(country, getLocale()) : '');
  let hysteriaMode = $derived(isHysteriaMode(modeId));
  let modeHidden = $derived(currentClients.length < platformClients.length);
  // On a device-limited plan, HWID-capable apps honor the limit; others each
  // consume a slot per launch (or, with backend enforcement on, fail to connect),
  // so we surface them separately. `gateDevices` is true only when it matters —
  // the backend's DEVICE capability comes from publicConfig, not an id literal.
  let gateDevices = $derived(
    deviceLimited &&
      (backendEntry(config.data?.backends, backend)?.capabilities.devices ?? backend !== 'outline'),
  );
  // Recommended = refreshes by itself; a raw-config mode has no link to
  // refresh, so every app stays in the main list there.
  let splitByRefresh = $derived(!rawConfigFirst);
  // An app importing the picked mirror gets none of the main link's headers,
  // so one that refreshes only through `profile-update-interval` has no
  // schedule there (src/shared/clientRecommendation.ts).
  function reasonFor(c: (typeof currentClients)[number]): NotRecommendedReason | null {
    return notRecommendedReason(c, { noRefreshHeader: mirrorLinkFor(c.format) !== null });
  }
  let recommendedClients = $derived(
    splitByRefresh ? storeClients.filter((c) => reasonFor(c) === null) : storeClients,
  );
  let notRecommendedGroups = $derived(
    splitByRefresh
      ? NOT_RECOMMENDED_REASONS.map((reason) => ({
          reason,
          clients: storeClients.filter((c) => reasonFor(c) === reason),
        })).filter((g) => g.clients.length > 0)
      : [],
  );

  // The "Not recommended" wording: the operator's text verbatim when set, else
  // the member's translated default.
  const GUIDANCE_KEYS: Record<ClientGuidanceField, MessageKey> = {
    title: 'setup.notRecommended.title',
    intro: 'setup.notRecommended.intro',
    refreshOffTitle: 'setup.notRecommended.refreshOffTitle',
    refreshOffBody: 'setup.notRecommended.refreshOffBody',
    manualOnlyTitle: 'setup.notRecommended.manualOnlyTitle',
    manualOnlyBody: 'setup.notRecommended.manualOnlyBody',
    unverifiedTitle: 'setup.notRecommended.unverifiedTitle',
    unverifiedBody: 'setup.notRecommended.unverifiedBody',
  };
  function guidance(field: ClientGuidanceField): string {
    return config.data?.clientGuidance?.[field]?.trim() || t(GUIDANCE_KEYS[field]);
  }
  const REASON_FIELDS: Record<
    NotRecommendedReason,
    { title: ClientGuidanceField; body: ClientGuidanceField }
  > = {
    refreshOff: { title: 'refreshOffTitle', body: 'refreshOffBody' },
    manualOnly: { title: 'manualOnlyTitle', body: 'manualOnlyBody' },
    unverified: { title: 'unverifiedTitle', body: 'unverifiedBody' },
  };

  // A one-tap import link is possible only with a (non-rawConfig) subscription
  // URL and an app that has an import scheme.
  let canImport = $derived(!rawConfigFirst && !!subscriptionUrl);
  // A picked mirror (not the key's own link), and the formats it holds now.
  let picked = $derived(
    mirror && mirror.publicUrl && mirror.publicUrl !== subscriptionUrl ? mirror : null,
  );
  let pickedFormats = $derived(picked ? mirrorFormatsOf(picked) : []);
  /** The picked mirror in this app's format, null when it holds none yet (or none is picked). */
  function mirrorLinkFor(format: MirrorFormat): string | null {
    return picked && pickedFormats.includes(format)
      ? mirrorFormatPath(picked.publicUrl, format)
      : null;
  }
  /** A mirror is picked but has no object in this app's format yet: the app keeps the main link. */
  function mirrorNotReady(format: MirrorFormat): boolean {
    return !!picked && !pickedFormats.includes(format);
  }
  function importLink(c: { schemeId: string | null; format: MirrorFormat }): string | null {
    if (!canImport || !subscriptionUrl) return null;
    return buildImportLink(
      c.schemeId,
      mirrorLinkFor(c.format) ?? subscriptionUrl,
      IMPORT_PROFILE_NAME,
    );
  }
  let copied = $state<string | null>(null);
  async function copy(url: string) {
    if (await copyText(url)) {
      copied = url;
      setTimeout(() => (copied = null), 1500);
    } else {
      toast.error(t('common.copyFailed'));
    }
  }

  // Per-card QR toggle (one open at a time), keyed by client name.
  let qrFor = $state<string | null>(null);

  // Per-client blurb ("why choose this app"): an admin-set catalog description
  // overrides the translated copy verbatim (all locales); else the built-in i18n
  // for known default apps, else nothing. Same pattern as connection-mode labels.
  const DESC_KEYS: Partial<Record<string, MessageKey>> = {
    Hiddify: 'setup.clientDesc.hiddify',
    Karing: 'setup.clientDesc.karing',
    Anywhere: 'setup.clientDesc.anywhere',
    'sing-box': 'setup.clientDesc.singBox',
    v2rayNG: 'setup.clientDesc.v2rayng',
    v2rayN: 'setup.clientDesc.v2rayn',
    'Clash Verge Rev': 'setup.clientDesc.clash',
    FlClash: 'setup.clientDesc.flclash',
    'Clash Meta for Android': 'setup.clientDesc.clashMetaForAndroid',
    // Formerly Mihomo Party: the copy never named it, so the key stays.
    'Clash Party': 'setup.clientDesc.mihomoParty',
    Throne: 'setup.clientDesc.throne',
    Shadowrocket: 'setup.clientDesc.shadowrocket',
    Outline: 'setup.clientDesc.outline',
  };
  function clientDesc(c: { name: string; description?: string }): string | null {
    if (c.description?.trim()) return c.description;
    const key = DESC_KEYS[c.name];
    return key ? t(key) : null;
  }

  // Apps whose own words the member needs, by name like DESC_KEYS: how to get
  // back online after a server change, how to add the key, and how to turn
  // updates on (docs/client-compatibility.md "Outdated settings, tested").
  // v2rayNG has no update setting here: on current Android it does not run
  // while the app is connected.
  const FIX_KEYS: Partial<Record<string, MessageKey>> = {
    v2rayNG: 'setup.fixSteps.v2rayng',
    v2rayN: 'setup.fixSteps.v2rayn',
  };
  // Only the Android versions of these were run, and the others have different
  // screens: the Android tab alone shows their steps.
  const ANDROID_FIX_KEYS: Partial<Record<string, MessageKey>> = {
    Hiddify: 'setup.fixSteps.hiddify',
    'sing-box': 'setup.fixSteps.singBox',
    'Clash Meta for Android': 'setup.fixSteps.clashMetaForAndroid',
    FlClash: 'setup.fixSteps.flclash',
    Karing: 'setup.fixSteps.karing',
    Outline: 'setup.fixSteps.outline',
  };
  const PASTE_KEYS: Partial<Record<string, MessageKey>> = {
    v2rayN: 'setup.pick.pasteHintV2rayn',
  };
  const AUTO_UPDATE_KEYS: Partial<Record<string, MessageKey>> = {
    v2rayN: 'setup.autoUpdate.v2rayn',
  };

  // WAI-ARIA tabs roving focus (same pattern as the old SetupGuidance).
  function tabKeydown(e: KeyboardEvent) {
    const forward = ['ArrowRight', 'ArrowDown'].includes(e.key);
    const backward = ['ArrowLeft', 'ArrowUp'].includes(e.key);
    if (!forward && !backward) return;
    e.preventDefault();
    const idx = PLATFORMS.findIndex((p) => p.key === active);
    const next = (idx + (forward ? 1 : -1) + PLATFORMS.length) % PLATFORMS.length;
    active = PLATFORMS[next]!.key;
    qrFor = null;
    (e.currentTarget as HTMLElement).parentElement
      ?.querySelector<HTMLElement>('[aria-selected="true"]')
      ?.focus();
  }

  // Step numbers in the member's own digits (Persian and Arabic included).
  const stepNumber = $derived(new Intl.NumberFormat(getLocale()));

  // The app we put first: on a device-limited plan the first one that
  // identifies the device, otherwise the first recommended one (the server
  // sort already puts open source and easiest first).
  let topPick = $derived(
    (gateDevices ? recommendedClients.find((c) => c.hwid) : undefined) ?? recommendedClients[0],
  );
  let otherClients = $derived(recommendedClients.filter((c) => c !== topPick));
  let platformLabel = $derived(t(PLATFORMS.find((p) => p.key === active)!.labelKey));
  // The install button says where it goes (derived from the URL).
  function installLabel(url: string): string {
    switch (installKind(url)) {
      case 'play':
        return t('setup.pick.installFrom', { store: t('setup.linkKind.play') });
      case 'appStore':
        return t('setup.pick.installFrom', { store: t('setup.linkKind.appStore') });
      case 'github':
        return t('setup.pick.installGithub');
      case 'file':
        return t('setup.pick.installApk');
      case 'website':
        return t('setup.pick.installWebsite');
    }
  }
  /** The link this app should get when the member copies it by hand. */
  function keyFor(c: { format: MirrorFormat }): string | null {
    if (!canImport || !subscriptionUrl) return null;
    return mirrorLinkFor(c.format) ?? subscriptionUrl;
  }
</script>

<!-- `setup-apps`: where the account page's app-notice hint sends the member. -->
<section id="setup-apps" class="@container panel scroll-mt-6">
  <h2 class="text-xl font-bold leading-tight focus:outline-none" tabindex="-1" data-setup-title>
    {t('setup.title')}
  </h2>
  <p class="mt-1.5 text-[15px] text-muted-foreground">
    {rawConfigFirst ? t('setup.pick.introRawConfig') : t('setup.pick.intro')}
  </p>

  <!-- Platform picker: one segmented row (the active platform inverted). -->
  <div class="mt-4 flex flex-wrap" role="tablist" aria-label={t('setup.title')}>
    {#each PLATFORMS as p (p.key)}
      <button
        type="button"
        role="tab"
        id="connect-tab-{p.key}"
        aria-selected={active === p.key}
        aria-controls="connect-panel-{p.key}"
        tabindex={active === p.key ? 0 : -1}
        onclick={() => {
          active = p.key;
          qrFor = null;
        }}
        onkeydown={tabKeydown}
        class="relative -ms-px min-h-11 border px-3.5 text-[15px] transition-colors first:ms-0 first:rounded-s-sm last:rounded-e-sm focus-visible:z-10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {active ===
        p.key
          ? 'z-[1] border-foreground bg-foreground font-bold text-background'
          : 'border-border text-body hover:text-foreground'}"
      >
        {t(p.labelKey)}
      </button>
    {/each}
  </div>

  <div
    role="tabpanel"
    id="connect-panel-{active}"
    aria-labelledby="connect-tab-{active}"
    class="mt-4"
  >
    {#if modeHidden && isXhttpMode(modeId)}
      <p class="mb-3 text-sm text-muted-foreground">{t('setup.xhttpOnly')}</p>
    {:else if modeHidden && hysteriaMode && currentClients.length > 0}
      <p class="mb-3 text-sm text-muted-foreground">{t('setup.hysteriaOnly')}</p>
    {/if}

    <!-- The three steps for one app: install, add the key, connect. -->
    {#snippet steps(c: (typeof currentClients)[number])}
      {@const link = importLink(c)}
      {@const key = keyFor(c)}
      {@const install = installLinks(c, active)}
      {@const fixKey =
        FIX_KEYS[c.name] ?? (active === 'android' ? ANDROID_FIX_KEYS[c.name] : undefined)}
      <ol class="space-y-4">
        <li class="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-2">
          <span class="font-display font-bold text-primary tabular-nums">
            {stepNumber.format(1)}
          </span>
          <div>
            <p class="font-semibold text-foreground">
              {t('setup.pick.installApp', { app: c.name })}
            </p>
            <a
              href={install.url}
              target="_blank"
              rel="noopener noreferrer"
              class="mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-sm border-2 border-border px-3 text-sm font-semibold transition-colors hover:bg-muted"
            >
              <ExternalLink class="size-3.5" />
              {installLabel(install.url)}
            </a>
            {#if install.other}
              <!-- The first link can be blocked where the member is: one more way. -->
              <p class="mt-2 text-sm text-muted-foreground">
                {t('setup.pick.installBlocked')}
                <a
                  href={install.other}
                  target="_blank"
                  rel="noopener noreferrer"
                  class="link-brand text-foreground"
                >
                  {installLabel(install.other)}
                </a>
              </p>
            {/if}
          </div>
        </li>
        <li class="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-2">
          <span class="font-display font-bold text-primary tabular-nums">
            {stepNumber.format(2)}
          </span>
          <div>
            <p class="font-semibold text-foreground">{t('setup.pick.addKey')}</p>
            {#if rawConfigFirst}
              <p class="mt-1 text-sm text-muted-foreground">{t('setup.step.importConfig')}</p>
            {:else if link}
              <div class="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2">
                <a
                  href={link}
                  class="inline-flex min-h-10 items-center gap-1.5 rounded-sm border-2 border-transparent bg-primary px-3 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90"
                >
                  {t('setup.pick.addTo', { app: c.name })}
                </a>
                <button
                  type="button"
                  onclick={() => (qrFor = qrFor === c.name ? null : c.name)}
                  aria-expanded={qrFor === c.name}
                  class="link-brand inline-flex items-center gap-1 text-sm text-muted-foreground"
                >
                  <QrCodeIcon class="size-3.5" />
                  {qrFor === c.name ? t('setup.pick.hideQr') : t('setup.pick.showQr')}
                </button>
                {#if key}
                  <button
                    type="button"
                    onclick={() => void copy(key)}
                    data-copy={key}
                    class="link-brand inline-flex items-center gap-1 text-sm text-muted-foreground"
                  >
                    {#if copied === key}<Check class="size-3.5" />{t(
                        'setup.pick.keyCopied',
                      )}{:else}<Copy class="size-3.5" />{t('setup.pick.copyKey')}{/if}
                  </button>
                {/if}
              </div>
              {#if qrFor === c.name}
                <div class="mt-3 flex flex-col items-center rounded-sm border border-border p-3">
                  <QrCode text={link} size={168} />
                  <p class="mt-2 max-w-xs text-center text-sm text-muted-foreground">
                    {t('setup.pick.qrHint', { app: c.name })}
                  </p>
                </div>
              {/if}
            {:else if key}
              <!-- Copy first, then where to paste it. -->
              <button
                type="button"
                onclick={() => void copy(key)}
                data-copy={key}
                class="mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-sm border-2 border-transparent bg-primary px-3 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90"
              >
                {#if copied === key}<Check class="size-3.5" />{t(
                    'setup.pick.keyCopied',
                  )}{:else}<Copy class="size-3.5" />{t('setup.pick.copyKey')}{/if}
              </button>
              <p class="mt-2 text-sm text-muted-foreground">
                {t(PASTE_KEYS[c.name] ?? 'setup.pick.pasteHint')}
              </p>
            {:else}
              <p class="mt-1 text-sm text-muted-foreground">{t('setup.step.import')}</p>
            {/if}
            {#if mirrorNotReady(c.format)}
              <p class="mt-2 text-sm text-muted-foreground">{t('setup.mirrorNotReady')}</p>
            {/if}
          </div>
        </li>
        <li class="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-2">
          <span class="font-display font-bold text-primary tabular-nums">
            {stepNumber.format(3)}
          </span>
          <p class="font-semibold text-foreground">{t('setup.pick.connect', { app: c.name })}</p>
        </li>
      </ol>
      <!-- A raw config has no subscription to update. -->
      {#if fixKey && !rawConfigFirst}
        <p class="mt-4 text-sm leading-relaxed text-body" data-fix-steps>{t(fixKey)}</p>
      {/if}
    {/snippet}

    <!-- Everything technical about an app, folded away. -->
    {#snippet about(c: (typeof currentClients)[number])}
      {@const desc = clientDesc(c)}
      {@const autoUpdateKey = AUTO_UPDATE_KEYS[c.name]}
      {@const facts = [
        c.openSource ? t('setup.openSource') : t('setup.proprietary'),
        c.easeOfUse === 'easy'
          ? t('setup.easeEasy')
          : c.easeOfUse === 'advanced'
            ? t('setup.easeAdvanced')
            : null,
        c.ipv6 === true ? t('setup.ipv6Works') : c.ipv6 === false ? t('setup.ipv4Only') : null,
      ].filter(Boolean)}
      <details class="group/about mt-4">
        <summary
          class="inline-flex cursor-pointer list-none items-center gap-1 text-sm text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden"
        >
          {t('setup.pick.about', { app: c.name })}
          <ChevronDown
            class="size-3.5 transition-transform group-open/about:rotate-180"
            aria-hidden="true"
          />
        </summary>
        <div class="mt-2 space-y-1.5 border-s-2 border-border ps-3 text-sm">
          {#if desc}<p class="leading-relaxed text-body">{desc}</p>{/if}
          {#if autoUpdateKey && !rawConfigFirst}
            <p class="leading-relaxed text-body" data-auto-update>{t(autoUpdateKey)}</p>
          {/if}
          <p class="text-muted-foreground">
            {facts.join(' · ')}{#if c.sourceUrl}
              <span aria-hidden="true">{' · '}</span>
              <a
                href={c.sourceUrl}
                target="_blank"
                rel="noopener noreferrer"
                class="link-brand text-muted-foreground"
              >
                {t('setup.viewSource')}
              </a>
            {/if}
          </p>
          {#if gateDevices && !c.hwid}
            <p class="text-muted-foreground">{t('setup.pick.noDeviceId')}</p>
          {/if}
        </div>
      </details>
    {/snippet}

    <!-- One app as a folded row: its name, and the steps when opened. -->
    {#snippet appRow(c: (typeof currentClients)[number])}
      <li class="border-t border-border/70 first:border-t-0">
        <details class="group/app" data-app={c.name}>
          <summary
            class="flex min-h-12 cursor-pointer list-none items-center justify-between gap-3 py-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
          >
            <span class="font-bold text-foreground">{c.name}</span>
            <ChevronDown
              class="size-4 shrink-0 text-muted-foreground transition-transform group-open/app:rotate-180"
              aria-hidden="true"
            />
          </summary>
          <div class="pb-4 pt-1">
            {@render steps(c)}
            {@render about(c)}
          </div>
        </details>
      </li>
    {/snippet}

    {#if noneInStore}
      <div class="rounded-sm border-2 border-border p-4" data-testid="none-in-store">
        <p class="font-bold text-foreground">{t('setup.store.noneTitle')}</p>
        <p class="mt-1 text-[15px] text-body">
          {t('setup.store.noneBody', { country: storeCountry })}
        </p>
        <details class="group/how mt-3">
          <summary
            class="inline-flex min-h-10 cursor-pointer list-none items-center gap-1 text-[15px] font-bold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
          >
            {t('setup.store.howTitle')}
            <ChevronDown
              class="size-4 transition-transform group-open/how:rotate-180"
              aria-hidden="true"
            />
          </summary>
          <ol class="mt-1 space-y-3 text-[15px] text-body">
            <li class="grid grid-cols-[1.75rem_minmax(0,1fr)]">
              <span class="font-bold tabular-nums">{stepNumber.format(1)}</span>
              <span>
                {t('setup.store.howCreate')}
                <a
                  href="https://account.apple.com"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="link-brand text-foreground"
                >
                  account.apple.com
                </a>
                <span class="mt-1 block">{t('setup.store.howKeepMain')}</span>
              </span>
            </li>
            <li class="grid grid-cols-[1.75rem_minmax(0,1fr)]">
              <span class="font-bold tabular-nums">{stepNumber.format(2)}</span>
              <span>{t('setup.store.howSignIn')}</span>
            </li>
            <li class="grid grid-cols-[1.75rem_minmax(0,1fr)]">
              <span class="font-bold tabular-nums">{stepNumber.format(3)}</span>
              <span>{t('setup.store.howInstall')}</span>
            </li>
          </ol>
          <p class="mt-3 text-sm text-muted-foreground">{t('setup.store.howWarning')}</p>
        </details>
        <p class="mt-3 text-[15px] text-body">{t('setup.store.haveOne', { apps: appNames })}</p>
      </div>
    {/if}

    <!-- One app first, ready to set up; the others one tap away. -->
    {#if topPick}
      <div
        class="rounded-sm border-2 border-primary/40 p-4 {noneInStore ? 'mt-4' : ''}"
        data-testid="top-pick"
      >
        <p class="text-sm font-semibold text-primary">
          {t('setup.pick.ourPick', { platform: platformLabel })}
        </p>
        <p class="mb-4 text-2xl font-bold text-foreground">{topPick.name}</p>
        {@render steps(topPick)}
        {@render about(topPick)}
      </div>
      {#if active === 'ios' && !noneInStore && topPick.appStoreMissing?.length && otherClients.length > 0}
        <!-- The Apple Account can belong to another country than the member is in. -->
        <p class="mt-3 text-sm text-muted-foreground">{t('setup.store.tryOther')}</p>
      {/if}
    {/if}
    {#if otherClients.length > 0}
      <details class="group/other mt-4 rounded-sm border border-border" data-testid="other-apps">
        <summary
          class="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-[15px] font-bold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
        >
          <span>
            {t('setup.pick.otherApps')}
            <span class="font-normal text-muted-foreground">
              ({stepNumber.format(otherClients.length)})
            </span>
          </span>
          <ChevronDown
            class="size-4 shrink-0 transition-transform group-open/other:rotate-180"
            aria-hidden="true"
          />
        </summary>
        <ul class="border-t border-border px-3">
          {#each otherClients as c (c.name)}
            {@render appRow(c)}
          {/each}
        </ul>
      </details>
    {/if}

    <!-- Apps that don't pick up new servers on their own: folded, by reason. -->
    {#if notRecommendedGroups.length > 0}
      {@const noneRecommended = recommendedClients.length === 0}
      <details
        class="group/nr mt-4 rounded-sm border border-border"
        open={noneRecommended}
        data-testid="not-recommended"
      >
        <summary
          class="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-[15px] font-bold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
        >
          <span>
            {guidance('title')}
            <span class="font-normal text-muted-foreground">
              ({stepNumber.format(notRecommendedGroups.reduce((n, g) => n + g.clients.length, 0))})
            </span>
          </span>
          <ChevronDown
            class="size-4 shrink-0 transition-transform group-open/nr:rotate-180"
            aria-hidden="true"
          />
        </summary>
        <div class="border-t border-border px-3 pb-2 pt-3">
          {#if noneRecommended}
            <p class="mb-2 text-sm font-semibold text-foreground">
              {t('setup.notRecommended.noneRecommended')}
            </p>
          {/if}
          <p class="text-sm leading-relaxed text-muted-foreground">{guidance('intro')}</p>
          {#each notRecommendedGroups as g (g.reason)}
            <div class="mt-4">
              <p class="text-sm font-bold text-foreground">
                {guidance(REASON_FIELDS[g.reason].title)}
              </p>
              <p class="mt-0.5 text-sm leading-relaxed text-muted-foreground">
                {guidance(REASON_FIELDS[g.reason].body)}
              </p>
              <ul class="mt-1">
                {#each g.clients as c (c.name)}
                  {@render appRow(c)}
                {/each}
              </ul>
            </div>
          {/each}
        </div>
      </details>
    {/if}

    <!-- Apps this member's App Store lacks: an account of another country's
         store can still install them. -->
    {#if missingClients.length > 0 && !noneInStore}
      <details class="group/store mt-4 rounded-sm border border-border" data-testid="not-in-store">
        <summary
          class="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-[15px] font-bold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
        >
          <span>
            {t('setup.store.missingTitle', { country: storeCountry })}
            <span class="font-normal text-muted-foreground">
              ({stepNumber.format(missingClients.length)})
            </span>
          </span>
          <ChevronDown
            class="size-4 shrink-0 transition-transform group-open/store:rotate-180"
            aria-hidden="true"
          />
        </summary>
        <div class="border-t border-border px-3 pb-2 pt-3">
          <p class="text-sm leading-relaxed text-muted-foreground">
            {t('setup.store.missingBody')}
          </p>
          <ul class="mt-1">
            {#each missingClients as c (c.name)}
              {@render appRow(c)}
            {/each}
          </ul>
        </div>
      </details>
    {/if}

    {#if currentClients.length === 0}
      <p
        class="rounded-sm border border-dashed border-border px-3 py-2 text-sm text-muted-foreground"
      >
        {hysteriaMode ? t('setup.hysteriaNoApps') : t('setup.noApps')}
      </p>
    {/if}

    {#if gateDevices}
      <p class="mt-3 text-sm text-muted-foreground">{t('setup.hwidNote')}</p>
    {/if}
  </div>
</section>
