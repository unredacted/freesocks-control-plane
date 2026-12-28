/**
 * Public bootstrap config (P7): the anonymous SPA reads this to render the
 * captcha widget, the tier-comparison table, and the backend chooser. Ported
 * from the old PublicConfig contract. Public + safe: the Cap SITE key is
 * public, tier limits are public, and only the backend enabled/label subset of
 * settings is exposed (never mode group/backend secrets). A plain query so it can be
 * served reactively or via the GET /api/v1/config HTTP route.
 */
import { resolveTierFeatures, type TierFeature } from '../src/shared/contracts/tierFeatures';
import { query } from './_generated/server';
import { publicConfigReturns } from './lib/publicConfigReturns';
import { directEnabled, resolveBillingConfig, resolveDirectCoins } from './lib/billingConfig';
import {
  readDonationState,
  readDonationHistory,
  bonusGbFromCents,
  effectiveBonusGb,
  currentMonthKey,
  currentMonthDailyGb,
  recentGiftsProjection,
} from './lib/donationBonus';
import { readFreeUsersHelped } from './lib/statusCounters';
import { resolveTheme } from './lib/themeConfig';
import { resolveVerification } from './lib/verificationConfig';
import { resolveSiteConfig } from './lib/siteConfig';
import { resolveClientGuidance } from './lib/clientGuidance';
import { publicAnalytics, resolveAnalyticsConfig } from './lib/analyticsConfig';
import {
  resolveTelegramConfig,
  resolveTelegramSecrets,
  verifiedBotUsername,
} from './lib/telegramConfig';
import { shopOpen, toShopBilling } from './lib/telegram/flow';
import { publicFamilyProjection } from './lib/connectionModes';
import { resolvePublicModes } from './lib/placement';
import { BACKEND_IDS } from './lib/backendIds';
import { CAPABILITIES } from './lib/backends/capabilities';
import { resolveClients, publicClients } from './lib/clientCatalog';
import { resolveLocations } from './lib/locations';
import { resolveReferralConfig } from './lib/referralConfig';
import { resolveCensoredCountries } from './lib/censoredCountries';
import { COUNTRY_QUESTION_KEY } from './lib/memberCountry';
import { resolveDiagnosticsConfig } from './lib/issueTelemetry';
import type { BackendId } from './lib/backendIds';

export const get = query({
  args: {},
  // The public projection is a declared shape: Convex rejects any field not
  // listed in publicConfigReturns (see that file).
  returns: publicConfigReturns,
  handler: async (ctx) => {
    const rows = await ctx.db.query('appSettings').collect();
    const settings: Record<string, unknown> = {
      'outline.enabled': false,
      'remnawave.enabled': true,
      'subscription.default_backend': 'remnawave',
      'subscription.user_choice_enabled': false,
      'subscription.backend_labels': { remnawave: 'Xray', outline: 'Outline' },
      // Free-account lifetime (days). Public so the signup flow can state the
      // real validity (DB-driven) instead of a hardcoded number that drifts.
      'freetier.expiryDays': 90,
      // Whether per-tier device (HWID) limits are enforced — drives the connect
      // UI's app-compatibility gating. Non-secret boolean.
      'devices.enforcementEnabled': false,
      // Whether the member page asks where a member connects from (the bit only).
      [COUNTRY_QUESTION_KEY]: false,
    };
    for (const row of rows) {
      if (!(row.key in settings)) continue;
      try {
        settings[row.key] = JSON.parse(row.value);
      } catch {
        /* keep default */
      }
    }

    const active = await ctx.db
      .query('tiers')
      .withIndex('by_active', (q) => q.eq('isActive', true))
      .collect();
    const seen = new Set<string>();
    const tiers = active
      .slice()
      .sort((a, b) => a.priority - b.priority)
      .filter((t) => (seen.has(t.slug) ? false : (seen.add(t.slug), true)))
      .map((t) => ({
        slug: t.slug,
        name: t.name,
        description: t.description ?? null,
        monthlyTrafficGb: t.monthlyTrafficGb,
        deviceLimit: t.deviceLimit,
        // Plan-card lines (Admin → Tiers); the defaults while none are set.
        features: resolveTierFeatures(t.features as TierFeature[] | undefined, t.isDefaultFree),
      }));

    const labels = settings['subscription.backend_labels'] as {
      remnawave: string;
      outline: string;
    };
    const environment = (process.env.ENVIRONMENT ?? 'production') as
      'production' | 'development' | 'test';

    // All the independent sub-resolvers fan out in ONE Promise.all: this
    // function became the single heaviest public query (each resolver is
    // itself many indexed point reads), and awaiting them sequentially marched
    // a slow datastore straight into the 1s UDF timeout (seen live on beta
    // 2026-07-31: "Restarting Isolate user_timeout ... publicConfig.js:get").
    const [
      billing,
      donationState,
      storedDonationHistory,
      freeUsersHelped,
      firstMirror,
      publicModes,
      referralCfg,
      theme,
      verification,
      site,
      analyticsCfg,
      locations,
      clientsCatalog,
      clientGuidance,
      censored,
      telegramCfg,
      telegramSecrets,
    ] = await Promise.all([
      // Public-safe billing catalog: prices, durations, which rails are live, and
      // the tier slug the membership maps to. No secrets (API keys/IPN secrets are
      // env-only). The SPA gates the upgrade UI on `billing.enabled` + `rails.*`.
      resolveBillingConfig(ctx.db),
      // Live shared donation bonus (GB) on every free user's monthly cap this month.
      readDonationState(ctx.db),
      readDonationHistory(ctx.db),
      // The rounded public figure only (stats:publicImpact), never the live
      // user counter: that row moves at every sign-up and would evict this
      // query's cached result each time.
      readFreeUsersHelped(ctx.db),
      // Is the opt-in "trouble connecting? try a mirror" affordance available? Only
      // a boolean (≥1 active mirror provider) — no provider details/secrets. Lets the
      // SPA hide the affordance entirely on a dormant deployment.
      // …and a per-member cap above zero (an operator sets it to 0 to pause new mirrors).
      Promise.all([
        ctx.db
          .query('mirrorProviders')
          .withIndex('by_active', (q) => q.eq('isActive', true))
          .first(),
        ctx.db
          .query('appSettings')
          .withIndex('by_key', (q) => q.eq('key', 'mirror.maxPerUser'))
          .unique(),
      ]).then(([provider, capRow]) => {
        let cap = 3;
        try {
          if (capRow) cap = Number(JSON.parse(capRow.value));
        } catch {
          /* the default applies */
        }
        return provider !== null && Number.isFinite(cap) && cap > 0 ? provider : null;
      }),
      // Resolved once: the family list is derived from it (a family with no visible
      // child is itself hidden), so the two must be computed from the same snapshot.
      resolvePublicModes(ctx.db),
      resolveReferralConfig(ctx.db),
      resolveTheme(ctx.db),
      resolveVerification(ctx.db),
      resolveSiteConfig(ctx.db),
      resolveAnalyticsConfig(ctx.db),
      resolveLocations(ctx.db),
      resolveClients(ctx.db),
      resolveClientGuidance(ctx.db),
      // Only for the country question's on/off bit: the list stays server-side.
      resolveCensoredCountries(ctx.db),
      resolveTelegramConfig(ctx.db),
      resolveTelegramSecrets(ctx.db),
    ]);
    const mirrorsEnabled = firstMirror !== null;
    const { modes: modeProjection, catalog: modeCatalog } = publicModes;

    // One appState read, only when direct NOWPayments is configured.
    const directNowpayments =
      directEnabled(billing, 'nowpayments') &&
      (await resolveDirectCoins(ctx.db, billing)).length > 0;
    const currentBonusGb = billing.donation.enabled
      ? effectiveBonusGb(donationState, billing.donation, Date.now())
      : 0;
    // Public impact projection: monthly GB-added ledger + the free-user count —
    // GB and user counts ONLY, never dollar amounts (revenue stays private).
    // The current month is synthesized from the live accumulator so the graph is
    // fresh even before the next donation upserts the stored ledger entry.
    let donationHistory: { month: string; bonusGb: number }[] = [];
    if (billing.donation.enabled) {
      const mk = currentMonthKey(Date.now());
      const stored = storedDonationHistory
        .filter((h) => h.monthKey !== mk)
        .map((h) => ({ month: h.monthKey, bonusGb: h.bonusGb }));
      // This month's own raise, matching what the ledger will freeze for it — NOT
      // the live pool, which can still hold last month's money now that a
      // donation's window runs 30 days rather than to the month's end.
      const thisMonthCents = donationState.monthKey === mk ? donationState.donatedCents : 0;
      const thisMonthGb = bonusGbFromCents(thisMonthCents, billing.donation);
      // Skip the synthesized entry on a deployment with no impact yet (empty
      // ledger + nothing this month) so the SPA's non-empty gate stays honest.
      const hasCurrent = currentBonusGb > 0 || thisMonthCents > 0;
      donationHistory =
        stored.length > 0 || hasCurrent
          ? [...stored, { month: mk, bonusGb: thisMonthGb }].slice(-12)
          : [];
    }

    return {
      membersJoinUrl: process.env.MEMBERS_JOIN_URL || undefined,
      membersAccountUrl: process.env.MEMBERS_ACCOUNT_URL || undefined,
      donateUrl: process.env.DONATE_URL || undefined,
      contactUrl: process.env.CONTACT_URL || undefined,
      // W1: self-hosted Cap. `apiEndpoint` is the SAME-ORIGIN path the browser
      // widget hits (Caddy proxies /cap → the Cap service), so challenge traffic
      // stays inside `connect-src 'self'`. `siteKey` is public.
      captcha: {
        apiEndpoint: process.env.CAP_PUBLIC_ENDPOINT || '/cap',
        siteKey: process.env.CAP_SITE_KEY ?? '',
      },
      // The deployment environment string is masked to 'production' outside
      // development (nothing in the SPA consumes it at runtime, and the raw
      // value is minor deployment-tier fingerprinting). Kept required in the
      // contract for older clients; genuinely 'development' only when set.
      environment:
        environment === 'development' ? ('development' as const) : ('production' as const),
      tiers,
      freeTierDays: settings['freetier.expiryDays'] as number,
      backends: {
        // Legacy per-id flags kept one release for cached SPAs; `list` is the
        // N-backend projection new clients consume.
        remnawaveEnabled: settings['remnawave.enabled'] as boolean,
        outlineEnabled: settings['outline.enabled'] as boolean,
        defaultBackend: settings['subscription.default_backend'] as BackendId,
        userChoiceEnabled: settings['subscription.user_choice_enabled'] as boolean,
        // Built field by field: the stored setting is a free JSON object, and the
        // declared return shape (publicConfigReturns) refuses any extra key.
        labels: { remnawave: labels.remnawave, outline: labels.outline },
        list: BACKEND_IDS.map((id) => ({
          id,
          label: labels[id] ?? id,
          enabled: settings[`${id}.enabled`] === true,
          // Member-safe capability subset: drives device-limit UI gating and
          // the access-key-vs-subscription delivery chrome. Never the full
          // server-side record.
          capabilities: {
            devices: CAPABILITIES[id].deviceManagement,
            accessKeyOnly: CAPABILITIES[id].accessKeyDelivery,
            // Can a member be moved to a different server at all? Needs at least
            // one lever — a placement to re-point, or a node pin to rotate. A
            // backend with neither (Outline) would show a control that could
            // only ever fail, so the SPA hides it.
            switchServer: CAPABILITIES[id].placement || CAPABILITIES[id].nodePinning,
          },
        })),
      },
      billing: {
        enabled: billing.enabled,
        rails: billing.rails,
        currency: billing.currency,
        tierSlug: billing.tierSlug,
        durations: billing.durations,
        cryptoMinMonths: billing.cryptoMinMonths,
        btcpayMinMonths: billing.btcpayMinMonths,
        // Direct checkout: whether each crypto rail shows its payment details on
        // our own page (NOWPayments: only once there is a coin to offer).
        direct: {
          // The coin list itself is GET /api/v1/billing/coins (it can run to
          // hundreds of entries; only the crypto checkout needs it).
          nowpayments: { enabled: directNowpayments },
          btcpay: { enabled: directEnabled(billing, 'btcpay') },
        },
        donation: {
          enabled: billing.donation.enabled,
          suggestedAmountsCents: billing.donation.suggestedAmountsCents,
          // NO per-amount GB map: bonusGb = cents × bonusGbPerUsd, so shipping it
          // disclosed the raw rate — and with currentBonusGb + history also
          // public, the month's donation REVENUE became exactly derivable
          // (defeating the GB-only posture). Amounts only; the rate stays
          // server-side. (Review B-F3.)
          minAmountCents: billing.donation.minAmountCents,
          monthlyBonusCapGb: billing.donation.monthlyBonusCapGb,
          // How long a gift keeps funding the pool — non-secret, and the donate
          // copy needs it to say what a donation actually buys.
          bonusWindowDays: billing.donation.bonusWindowDays,
          currentBonusGb,
          // Active free users the shared bonus reaches (daily-reconciled
          // counter) — rounded DOWN to the nearest 10 so the public bootstrap
          // doesn't carry an exact live fleet-size signal (the /status page
          // bands load for the same reason).
          freeUsersHelped,
          // Per-month bonus-GB ledger (last 12; GB only — no dollar amounts).
          history: donationHistory,
          // Month-to-date cumulative bonus-GB series (one value per UTC day,
          // 1st → today) for the impact graph. Same GB-only posture: the
          // conversion rate stays server-side, so per-day dollars remain
          // underivable, exactly like `currentBonusGb`.
          currentMonthDaily: billing.donation.enabled
            ? currentMonthDailyGb(donationState, billing.donation, Date.now())
            : [],
          // The gifts still funding the pool (day + GB + when each stops),
          // so members can see when donations landed and how long each lasts.
          // GB only — same posture as `currentMonthDaily` (per-day GB is
          // already derivable from its deltas, so nothing new leaks).
          recentGifts: billing.donation.enabled
            ? recentGiftsProjection(donationState, billing.donation, Date.now())
            : [],
        },
      },
      mirrorsEnabled,
      // Whether the member page asks where a freedom-family member connects from
      // (at sign-up and for a mirror): the switch AND a non-empty list. Only the
      // bit: the list itself and every answer stay behind the sealed routes.
      countryQuestion: settings[COUNTRY_QUESTION_KEY] === true && censored.codes.length > 0,
      // Whether the account page may ask a returning member its one optional
      // question (convex/returnQuestion.ts). The browser decides who is returning.
      returnQuestion: (await resolveDiagnosticsConfig(ctx.db)).returnQuestion,
      // Referral-program knobs (enabled + the bonus-days numbers for the
      // signup/account copy). Non-secret; drives the referral surfaces.
      referrals: {
        enabled: referralCfg.enabled,
        refereeBonusDays: referralCfg.refereeBonusDays,
        referrerBonusDays: referralCfg.referrerBonusDays,
        vestingDays: referralCfg.vestingDays,
      },
      // Device-limit enforcement master switch (non-secret). When false the SPA
      // hides device-limit UI + app-compatibility gating (unlimited-by-default).
      devices: {
        enforcementEnabled: settings['devices.enforcementEnabled'] as boolean,
      },
      // Admin-selected brand theme (preset + optional hue), applied client-side
      // over the baked default. Non-secret; always present (fail-safe default).
      theme,
      // Admin-configured HPKE verification channels (non-secret): which off-CDN
      // channels the "Verify connection" backend shows, and whether to surface the
      // whole HPKE badge/backend at all. The backend renders only the set channels.
      verification,
      // Admin-configured site chrome (non-secret): the announcement banner (toggle
      // + text) and the footer "View source" repo link (toggle + https URL). Both
      // resolve to safe defaults (off/empty) until the operator sets them.
      site,
      // Analytics origin: ONLY the effective on/off bit (toggle AND configured).
      // The Umami host + website id are server-side-only — publicAnalytics's
      // narrow return type is the structural guarantee they can't leak here.
      analytics: publicAnalytics(analyticsCfg),
      // The official Telegram gift shop, so the site can link (and vouch for)
      // the real bot: only its public username, only while the shop is open
      // (the bot's own test: switched on, billing on, something to sell) and
      // the bot can actually answer (a webhook secret is set, and the webhook
      // was registered for the bot whose token is saved now). The name is the
      // one Telegram reported for that token at Register, and only while it
      // matches the configured one: a mistyped or renamed bot hides the link.
      telegram:
        telegramSecrets.webhookSecret &&
        shopOpen(telegramCfg, toShopBilling(billing)) &&
        verifiedBotUsername(telegramCfg, telegramSecrets.botToken)
          ? { botUsername: verifiedBotUsername(telegramCfg, telegramSecrets.botToken)! }
          : null,
      // Member-facing connection-mode catalog: the PARENT families a member picks
      // first, plus their transport sub-choices (id + family + label + description
      // + deliveryStyle + isDefault + available = enabled AND placement pool
      // bound). Admin-disabled entries are omitted entirely. NEVER a mode group UUID.
      connectionModes: modeProjection,
      connectionModeFamilies: publicFamilyProjection(modeCatalog.families, modeProjection),
      // Member-facing node-location catalog (active Remnawave instances with a
      // location set): code + display label + a coarse online bit. Never a URL
      // or credential. Drives the location picker at issuance; the SPA hides
      // the picker when fewer than two locations exist.
      locations,
      // Member-facing recommended-client catalog (CMS-managed `clients` table, or
      // the compiled defaults when unseeded). Public-safe: names, platforms, install
      // links, hwid flag, and the import scheme id (the SPA maps it to a deep-link
      // builder). No secrets. Drives the single "set up your app" section.
      clients: publicClients(clientsCatalog),
      // The operator's wording for the "Not recommended" app group (only the
      // fields set; the SPA's translated defaults fill the rest).
      clientGuidance,
    };
  },
});
