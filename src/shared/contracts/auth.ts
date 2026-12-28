import { z } from 'zod';
import { TierFeatureSchema } from './tierFeatures';
import { BackendId } from './backends';
import { PublicConnectionMode, PublicConnectionModeFamily } from './connectionModes';
import { MIRROR_FORMATS } from '../mirrorFormats';
import {
  AUTO_REFRESH_VALUES,
  CLIENT_GUIDANCE_FIELDS,
  type ClientGuidanceField,
} from '../clientRecommendation';

/**
 * CMS-sourced URL fields that flow to href: https-only or '' (unset). The
 * server sanitizes these namespaces at write; this is the client-side
 * defense-in-depth so a `javascript:` value can never reach an href even if a
 * future write path skips the sanitizer (mirrors CheckoutResponse.redirectUrl).
 */
const httpsUrl = z.string().refine((u) => u.startsWith('https://'), { message: 'must be https' });
const httpsOrEmpty = z.string().refine((u) => u === '' || u.startsWith('https://'), {
  message: 'must be https or empty',
});

/** An admin-uploaded site image (convex/lib/siteImage.ts): the version is a
 *  hex digest prefix, so it is safe to put in a URL as is. */
export const SiteImageRef = z.object({
  version: z.string().regex(/^[0-9a-f]{16}$/),
  width: z.number().int().positive(),
  height: z.number().int().positive(),
});
export type SiteImageRef = z.infer<typeof SiteImageRef>;

export const AuthMeResponse = z.object({
  authenticated: z.boolean(),
  member: z
    .object({
      // Slug is admin-controlled free text; never the narrower TierSlug enum
      // (a renamed/custom slug must not make zod reject a valid response).
      tier: z.object({ slug: z.string().min(1), name: z.string() }),
    })
    .optional(),
});
export type AuthMeResponse = z.infer<typeof AuthMeResponse>;

export const LoginRedirectQuery = z.object({
  returnTo: z.string().optional(),
});
export type LoginRedirectQuery = z.infer<typeof LoginRedirectQuery>;

/**
 * `POST /api/v1/auth/account-login` success: `popSessionToken` is the public
 * per-session PoP-binding token (absent on legacy/unbound responses);
 * `lapsedDowngrade` flags a member whose membership lapsed while they were away
 * (the SPA shows the re-welcome state).
 */
export const AccountLoginResponse = z.object({
  ok: z.boolean(),
  popSessionToken: z.string().optional(),
  lapsedDowngrade: z.boolean().optional(),
});
export type AccountLoginResponse = z.infer<typeof AccountLoginResponse>;

export const AdminAuthStatus = z.object({
  hasAdmins: z.boolean(),
  bootstrapAvailable: z.boolean(),
  /**
   * Whether the caller currently has a valid admin cookie session. Used by
   * AdminEntry to skip the login form and redirect to the admin app when an
   * already-signed-in admin lands on `/admin` directly.
   */
  signedIn: z.boolean(),
});
export type AdminAuthStatus = z.infer<typeof AdminAuthStatus>;

/** Public projection of the direct-checkout config (see PublicConfig.billing.direct). */
export const PublicDirectCheckout = z.object({
  /** The coin list itself is GET /api/v1/billing/coins (DirectCoinsResponse). */
  nowpayments: z.object({ enabled: z.boolean() }),
  btcpay: z.object({ enabled: z.boolean() }),
});
export type PublicDirectCheckout = z.infer<typeof PublicDirectCheckout>;
const PUBLIC_DIRECT_DEFAULT: PublicDirectCheckout = {
  nowpayments: { enabled: false },
  btcpay: { enabled: false },
};

export const PublicConfig = z.object({
  membersJoinUrl: z.string().url().optional(),
  membersAccountUrl: z.string().url().optional(),
  /**
   * Where the renew/upgrade callouts point (P1-13). `donateUrl` is the primary
   * CTA for lapsed/expiring members (FreeSocks is donation-funded); `contactUrl`
   * is the secondary "contact us" link (e.g. to redeem a membership code). Both
   * optional; the UI omits a missing one rather than rendering a dead link.
   */
  donateUrl: z.string().url().optional(),
  contactUrl: z.string().url().optional(),
  /**
   * W1: self-hosted Cap captcha. `apiEndpoint` is the same-origin path the widget
   * hits (e.g. `/cap`); the widget's data-cap-api-endpoint is
   * `${apiEndpoint}/${siteKey}/`. `siteKey` empty => captcha not configured (the
   * UI can fall back / the dev bypass applies server-side).
   */
  captcha: z.object({
    apiEndpoint: z.string(),
    siteKey: z.string(),
  }),
  environment: z.enum(['production', 'development', 'test']),
  /**
   * Public-safe tier limits so the marketing/comparison UI renders the actual
   * enforced numbers (straight from the DB) instead of hardcoded copies that
   * silently drift from the seed. Active tiers only, ordered by `priority`
   * ascending (free → patron), deduped by slug. Deliberately excludes every
   * sensitive field: no backend/squad identifiers.
   */
  tiers: z.array(
    z.object({
      // Free-form: admins may define custom tier slugs (the admin contract
      // allows any string), so this must not be the narrower TierSlug enum;
      // an out-of-enum slug must never 500 this public endpoint.
      slug: z.string(),
      name: z.string(),
      // Admin-editable marketing line (Admin → Tiers). Surfaced on the
      // comparison cards so tier copy is DB-driven, not hardcoded in the SPA.
      description: z.string().nullable(),
      monthlyTrafficGb: z.number().int(), // 0 = unlimited
      deviceLimit: z.number().int(),
      // Plan-card feature lines (src/shared/contracts/tierFeatures.ts). Default
      // [] keeps an SPA meeting an older server rendering the limits only.
      features: z.array(TierFeatureSchema).optional().default([]),
    }),
  ),
  /** Free-account lifetime in days (the admin-editable `freetier.expiryDays`
   *  setting). Lets the signup flow state the real validity instead of a
   *  hardcoded number that drifts from the server's actual expiry. */
  freeTierDays: z.number().int(),
  /**
   * Public subset of AppSettings the SPA needs to render the backend chooser
   * on `/get-key` and pick the right labels everywhere else. This is the only
   * way anonymous users learn about the backend toggle state; the full
   * `/api/v1/admin/settings` endpoint is admin-only.
   *
   * `userChoiceEnabled` gates whether the chooser is rendered at all; when
   * false, the server picks `defaultBackend` and the SPA shouldn't tease the
   * user with an option they can't use.
   */
  backends: z.object({
    /** DEPRECATED per-id flags (kept one release for cached SPAs; use `list`). */
    remnawaveEnabled: z.boolean(),
    outlineEnabled: z.boolean(),
    defaultBackend: BackendId,
    userChoiceEnabled: z.boolean(),
    labels: z.object({
      remnawave: z.string(),
      outline: z.string(),
    }),
    /** The N-backend projection: every backend type with its member-facing
     *  label, enabled flag, and a MEMBER-SAFE capability subset (device-limit
     *  UI gating; access-key vs subscription delivery chrome). Defaulted for
     *  deploy skew — the client synthesizes from the legacy flags when empty. */
    list: z
      .array(
        z.object({
          id: z.string(),
          label: z.string(),
          enabled: z.boolean(),
          capabilities: z.object({
            devices: z.boolean(),
            accessKeyOnly: z.boolean(),
            /** Whether this backend can move a key to a different server at all.
             *  Defaulted for deploy skew (older backends omit it) — false, so a
             *  stale config hides the control rather than showing a dead one. */
            switchServer: z.boolean().optional().default(false),
          }),
        }),
      )
      .optional()
      .default([]),
  }),
  /**
   * Public billing catalog for the self-service membership upgrade. Prices and
   * durations are public; the SPA renders the upgrade UI only when `enabled` is
   * true and shows a payment method only when its `rails.*` flag is true.
   * `amountCents` is in `currency` (ISO 4217). No secrets here (processor API
   * keys / IPN secrets are server-side env only).
   */
  billing: z.object({
    enabled: z.boolean(),
    rails: z.object({
      nowpayments: z.boolean(),
      // Additive rail — default keeps a newer SPA parsing an older backend's config.
      btcpay: z.boolean().default(false),
      stripe: z.boolean(),
      paypal: z.boolean(),
    }),
    currency: z.string(),
    tierSlug: z.string(),
    durations: z.array(
      z.object({
        months: z.number().int(),
        amountCents: z.number().int(),
      }),
    ),
    /** Minimum term (months) the crypto rail accepts (per-coin minimums; XMR's
     * is high). The SPA disables shorter terms when crypto is the chosen method. */
    cryptoMinMonths: z.number().int(),
    /** Minimum term (months) the BTCPay rail accepts (default 1; Lightning has
     * no per-coin floor — this is an operator-tunable hygiene knob). */
    btcpayMinMonths: z.number().int().default(1),
    /**
     * Direct checkout per crypto rail: when `enabled`, the payment details show
     * on our own page instead of the processor's (the coins come from
     * GET /api/v1/billing/coins). Defaulted for deploy skew (older backends
     * omit it = everything hosted).
     */
    direct: PublicDirectCheckout.default(PUBLIC_DIRECT_DEFAULT),
    /**
     * Optional donations. Public so the picker can render preset amounts and the
     * "adds ~N GB to every free user" copy. `currentBonusGb` is the bonus live on
     * every free user's cap right now (every donation still inside its funding
     * window). Defaulted so a newer SPA still parses an older backend's config.
     */
    donation: z
      .object({
        enabled: z.boolean(),
        suggestedAmountsCents: z.array(z.number().int()),
        minAmountCents: z.number().int(),
        monthlyBonusCapGb: z.number(),
        /** How many days one donation keeps funding the shared pool. Defaulted for
         *  deploy skew (older backends omit it). */
        bonusWindowDays: z.number().int().optional().default(30),
        currentBonusGb: z.number(),
        /** Active free users the shared bonus reaches (daily-reconciled count,
         *  rounded DOWN to the nearest 10 — never an exact fleet-size signal). */
        freeUsersHelped: z.number().default(0),
        /** Per-month bonus-GB ledger (last 12) for the impact graphs. GB only —
         *  dollar amounts are never projected publicly. */
        history: z.array(z.object({ month: z.string(), bonusGb: z.number() })).default([]),
        /** Cumulative bonus-GB series for the WHOLE current month (one value per
         *  UTC day, 1st → last day; days after today repeat today's total). GB
         *  only. Defaulted for deploy skew (older backends omit it). */
        currentMonthDaily: z.array(z.number()).optional().default([]),
        /** Gifts still funding the pool: UTC day ('YYYY-MM-DD'), GB added, and
         *  the epoch-ms instant each stops funding it — powers the graph's
         *  donation dates + the "lasts until" rows. GB only; defaulted for
         *  deploy skew. */
        recentGifts: z
          .array(z.object({ day: z.string(), gb: z.number(), expiresAt: z.number() }))
          .optional()
          .default([]),
      })
      .default({
        enabled: false,
        suggestedAmountsCents: [],
        minAmountCents: 0,
        monthlyBonusCapGb: 0,
        bonusWindowDays: 30,
        currentBonusGb: 0,
        freeUsersHelped: 0,
        history: [],
        currentMonthDaily: [],
        recentGifts: [],
      }),
  }),
  /** Whether the opt-in "trouble connecting? try a mirror" affordance is available
   *  (≥1 active mirror provider). The SPA hides it entirely when false. */
  mirrorsEnabled: z.boolean().optional(),
  /**
   * Ask where a freedom-family member connects from at sign-up and when a key
   * with no answer gets a mirror (`delivery.country.ask` AND a non-empty
   * censored-country list). Only the bit; the options come from the sealed
   * connection-region route. Absent on an older backend = not asked.
   */
  countryQuestion: z.boolean().optional(),
  /** The account page may ask a returning member one optional question
   *  (contracts/returnQuestion.ts). Absent from an older server: off. */
  returnQuestion: z.boolean().optional(),
  /**
   * The referral program's public knobs: whether the signup field + account
   * card render, and the bonus-days numbers so the copy can state the real
   * reward ("you each get N extra days"). No user data. Defaulted for
   * forward-compat with an older backend.
   */
  referrals: z
    .object({
      enabled: z.boolean(),
      refereeBonusDays: z.number().int(),
      referrerBonusDays: z.number().int(),
      vestingDays: z.number().int(),
    })
    .default({ enabled: false, refereeBonusDays: 0, referrerBonusDays: 0, vestingDays: 0 }),
  /** Device-limit (HWID) enforcement master switch. When false, device limits
   *  are off deployment-wide and the connect UI hides app-compatibility gating.
   *  Optional/defaulted for forward-compat. */
  devices: z
    .object({ enforcementEnabled: z.boolean() })
    .optional()
    .default({ enforcementEnabled: false }),
  /** Admin-selected brand theme (W3-3): a preset id + optional hue override,
   *  applied client-side over the baked default. Optional for forward-compat. */
  theme: z
    .object({
      preset: z.string(),
      hue: z.number().nullable(),
    })
    .optional(),
  /** Admin-configured HPKE verification channels (non-secret): the off-CDN
   *  channels the "Verify connection" panel shows (empty string = unset, omitted)
   *  and whether to surface the HPKE badge/panel at all. Optional for forward-compat. */
  verification: z
    .object({
      showPanel: z.boolean(),
      releaseUrl: httpsOrEmpty,
      onionAddress: z.string(),
      sourceUrl: httpsOrEmpty,
      extensionUrl: httpsOrEmpty,
    })
    .optional(),
  /** Admin-configured site chrome (non-secret): the announcement banner (a
   *  toggle + operator-typed text, rendered as escaped text — never HTML) and the
   *  footer "View source" repo link (a toggle + an https-only URL; '' = unset).
   *  Both default off/empty until set. Optional for forward-compat. */
  site: z
    .object({
      bannerEnabled: z.boolean(),
      bannerText: z.string(),
      /** Optional banner link (an <a> after the text): https-only URL + visible
       *  label; '' = no link. Defaulted for deploy skew (older backends). */
      bannerLinkUrl: httpsOrEmpty.optional().default(''),
      bannerLinkLabel: z.string().optional().default(''),
      repoEnabled: z.boolean(),
      repoUrl: httpsOrEmpty,
      tosUrl: httpsOrEmpty,
      privacyUrl: httpsOrEmpty,
      // Deploy-skew safety: default '' so a newer SPA parsing an older backend's
      // /config (without these keys yet) doesn't fail the whole config parse.
      transparencyUrl: httpsOrEmpty.optional().default(''),
      socialXUrl: httpsOrEmpty.optional().default(''),
      socialMastodonUrl: httpsOrEmpty.optional().default(''),
      socialBlueskyUrl: httpsOrEmpty.optional().default(''),
      /** Support email for mailto: links; '' = unset (support links hidden). */
      supportEmail: z.string().optional().default(''),
      /** Home hero title/subtitle overrides (verbatim, all locales); '' = the
       *  built-in translated copy (i18n stays authoritative). */
      heroTitle: z.string().optional().default(''),
      heroSubtitle: z.string().optional().default(''),
      /** Rotating hero title variants (verbatim, all locales): 2+ animates the
       *  home hero; 1 shows it statically; [] falls back to heroTitle, then the
       *  built-in translated variant list. */
      heroTitles: z.array(z.string()).optional().default([]),
      /** The admin-uploaded home page image, served at
       *  `/api/v1/site/home-image?v=<version>`; null = the built-in one. The
       *  size lets the page reserve its space. Defaulted for deploy skew. */
      homeImage: SiteImageRef.nullable().optional().default(null),
    })
    .optional(),
  /** Whether the SPA should send its anonymous pageview beacon to
   *  POST /api/v1/telemetry. ONLY this boolean: the operator's Umami host +
   *  website id are server-side only and never reach a client. Optional +
   *  defaulted for deploy skew (same reason as site.transparencyUrl above). */
  analytics: z.object({ enabled: z.boolean() }).optional().default({ enabled: false }),
  /** The official Telegram gift shop bot (gift codes only), while its shop is
   *  open; null otherwise. Only the public username. Optional for deploy skew. */
  telegram: z.object({ botUsername: z.string() }).nullable().optional().default(null),
  /** Member-facing connection-mode catalog (the transport chooser): the LEAF
   *  sub-choices. `family` names the parent mode the leaf belongs to (see
   *  `connectionModeFamilies`); `isFamilyDefault` is the leaf selected when a
   *  member picks that family without choosing a transport. `deliveryStyle`
   *  (url vs rawConfig) drives delivery behavior; `available` = the mode is
   *  enabled AND its backend placement pool is bound. Admin-DISABLED modes are
   *  omitted entirely, so a mode the member is currently on may be absent —
   *  the SPA synthesizes an entry for it rather than showing an empty picker.
   *  `label`/`description` are null unless the admin set them — a non-null value
   *  overrides the SPA's translated copy verbatim (all locales). NEVER a squad
   *  UUID. Data-driven (string ids). Optional/defaulted for forward-compat. */
  connectionModes: z.array(PublicConnectionMode).optional().default([]),
  /** The PARENT modes a member picks first ("Freedom Mode", "Privacy Mode").
   *  Only families that are enabled and still have at least one visible child
   *  appear. Purely presentational — nothing is ever issued against a family;
   *  the value committed to the server is always a leaf `connectionModes[].id`. */
  connectionModeFamilies: z.array(PublicConnectionModeFamily).optional().default([]),
  /** Member-facing node-location catalog (active Remnawave instances with a
   *  location set, deduped by code): the picker a member chooses their config's
   *  location from. `online` = ≥1 healthy instance at that location; `load` is
   *  the coarse public load band (quiet/busy/crowded, 'unknown' when there's
   *  no data). No URLs, credentials, or raw counts. Optional/defaulted for
   *  forward-compat; the SPA hides the picker with fewer than two entries. */
  locations: z
    .array(
      z.object({
        code: z.string(),
        label: z.string(),
        online: z.boolean(),
        load: z.enum(['quiet', 'busy', 'crowded', 'unknown']).optional(),
        // Coarse city coordinates for the account-page map (null until the
        // operator sets them; the label already names the city publicly).
        coords: z.object({ lat: z.number(), lng: z.number() }).nullable().optional().default(null),
        // The tier slugs this location is open to; null = every tier. A
        // members-only location is listed (as "Members"), never issued to
        // another tier.
        tiers: z.array(z.string()).nullable().optional().default(null),
      }),
    )
    .optional()
    .default([]),
  /** CMS-managed recommended-client catalog for the single "set up your app"
   *  section. Public-safe (no secrets). `schemeId` maps to a client-side deep-link
   *  import builder (null = manual / QR only). Defaulted for forward-compat. */
  clients: z
    .array(
      z.object({
        name: z.string(),
        platforms: z.array(z.string()),
        backends: z.array(BackendId),
        homepageUrl: httpsUrl,
        /** A platform's own install page, shown before the homepage there. */
        installUrls: z
          .object({
            android: httpsUrl.optional(),
            ios: httpsUrl.optional(),
            windows: httpsUrl.optional(),
            desktop: httpsUrl.optional(),
          })
          .optional(),
        /** Countries whose App Store lacks the app (src/shared/appStores.ts):
         *  an iPhone user there is offered another one. */
        appStoreMissing: z.array(z.string()).optional(),
        schemeId: z.string().nullable(),
        hwid: z.boolean(),
        openSource: z.boolean().optional().default(false),
        license: z.string().optional(),
        sourceUrl: httpsOrEmpty.optional(),
        easeOfUse: z.enum(['easy', 'moderate', 'advanced']).optional(),
        /** Verified IPv6-through-tunnel behavior; absent = untested. */
        ipv6: z.boolean().optional(),
        /** XHTTP under REALITY as FCP delivers it; false = hidden on an XHTTP
         *  mode, absent = untested. */
        xhttp: z.boolean().optional(),
        /** Hysteria 2 with its pinned certificate, from recorded evidence;
         *  only true is offered on a Hysteria mode. */
        hysteria2: z.boolean().optional(),
        /** How the app refreshes the subscription: on (by itself) / off (once
         *  turned on) / never (by hand); absent = not verified. Only `on` apps
         *  are recommended (src/shared/clientRecommendation.ts). */
        autoRefresh: z.enum(AUTO_REFRESH_VALUES).optional(),
        /** An `on` app that refreshes only through FCP's profile-update-interval
         *  header: on a mirror link (no headers) it counts as refresh off. */
        refreshViaHeader: z.boolean().optional(),
        /** Admin-set blurb (verbatim in every locale); absent = the SPA's
         *  built-in translated copy for known default apps. */
        description: z.string().optional(),
        /** The subscription format the app reads: which mirror object it imports. */
        format: z.enum(MIRROR_FORMATS).optional().default('links'),
      }),
    )
    .optional()
    .default([]),
  /** The operator's wording for the "Not recommended" app group: only the
   *  fields set (src/shared/clientRecommendation.ts); the SPA's translated
   *  defaults fill the rest. Defaulted for skew. */
  clientGuidance: z
    .object(
      Object.fromEntries(CLIENT_GUIDANCE_FIELDS.map((f) => [f, z.string().optional()])) as Record<
        ClientGuidanceField,
        z.ZodOptional<z.ZodString>
      >,
    )
    .optional()
    .default({}),
});
export type PublicConfig = z.infer<typeof PublicConfig>;
