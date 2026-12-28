import { z } from 'zod';
import { ACCOUNT_DELETE_CONFIRM } from './accountDelete';
import { MemberCurrentMode } from './connectionModes';
import { UserStatus } from './common';
import { SubscriptionMirror } from './subscription';
import { APP_NOTICE_FAMILIES } from './appNotice';
import { BackendId } from './admin';
import { SWITCH_SERVER_REASONS } from './switchServerReasons';

// Tier slugs are admin-controlled free text (the admin tier validator accepts
// any string), so the member-facing contracts accept any non-empty string here
// rather than a fixed enum — a renamed/custom slug must not make zod reject an
// otherwise-valid response. Mirrors the same widening on PublicConfig.tiers[].slug.
const Slug = z.string().min(1);

/**
 * A member's own profile settings (the account page's "Advanced settings",
 * convex/lib/profileSettings.ts): applied to every configuration their apps
 * fetch. Only what FCP itself controls in the configuration; the apps' own
 * settings (their TUN block, its DNS hijack) are theirs.
 */
export const ProfileSettings = z.object({
  /** They run their own DNS resolver: Clash-format configurations answer DNS
   *  with real addresses (redir-host) instead of the fake-ip range. */
  ownResolver: z.boolean(),
});
export type ProfileSettings = z.infer<typeof ProfileSettings>;

export const AccountResponse = z.object({
  user: z.object({
    // Convex document id (string) since the P10 migration; was an integer PK.
    id: z.string(),
    status: UserStatus,
    // W3: non-secret `FS-XXXX-XXXX` support handle (null until backfilled).
    supportId: z.string().nullable(),
    tier: z.object({
      slug: Slug,
      name: z.string(),
      monthlyTrafficGb: z.number(),
      deviceLimit: z.number(),
      /**
       * Backend the tier itself is bound to. The SPA reads this on /account to
       * label "Your tier" with a "via Remnawave / via Outline" indicator, and
       * to decide whether to show the "Switch backend" CTA (it appears only
       * when a peer tier on the other backend exists for the same membership
       * type, server-side logic; client just gates on `peerBackend`).
       */
      backend: BackendId,
      /** True when this tier's device limit is actually enforced (tier opts in
       *  AND the global toggle is on). The SPA gates app-compatibility copy on
       *  it. Optional/defaulted for forward-compat. */
      deviceLimited: z.boolean().optional().default(false),
      /** May this member move their key to another location ("Switch
       *  location", or a location change on "Create a new key")? Paid tiers by
       *  default. Defaulted for forward-compat. */
      canSwitchLocation: z.boolean().optional().default(false),
    }),
    membership: z
      .object({
        expiresAt: z.string().datetime().nullable(),
        isCurrent: z.boolean(),
      })
      .nullable(),
    /** The member's chosen connection mode (transport) id. The server sends the
     *  resolved catalog default when unset. A plain string (data-driven catalog).
     *  Optional for rolling-deploy compat. */
    connectionModeId: z.string().optional(),
    /** Fully-resolved projection of the CURRENT mode — present even when the
     *  mode is admin-disabled or gone from the catalog, so the client renders
     *  the right delivery UI + label instead of a raw slug. Optional for
     *  rolling-deploy compat; prefer it over joining connectionModeId against
     *  publicConfig (which omits disabled modes). */
    currentMode: MemberCurrentMode.nullable().optional(),
    /** ISO timestamp of the member's first settled donation, or null if they've
     *  never donated. Drives the persistent account donor badge. Optional for
     *  rolling-deploy compat. */
    donorSince: z.string().datetime().nullable().optional(),
    /** Lifetime settled donation total (cents) + how many settled orders carried
     *  one — the member's own impact figures. Optional/defaulted for
     *  rolling-deploy compat. */
    donatedCentsTotal: z.number().optional().default(0),
    donationCount: z.number().int().optional().default(0),
    /** GB equivalent of the member's giving, computed server-side (the raw
     *  GB-per-dollar rate is never shipped to the client). Additive. */
    donatedGbTotal: z.number().optional().default(0),
    createdAt: z.string().datetime(),
  }),
  subscription: z
    .object({
      // Account-only bearers receive subscription metadata with url and shortUuid
      // set to '', subToken set to null, and mirrors set to [].
      // The RAW backend subscription URL (fallback). The SPA prefers the
      // FCP-fronted URL it builds from `subToken` + its own origin (see
      // subscriptionDisplayUrl); `url` is only used for legacy subs with no token.
      // Plain string, NOT .url(): an Outline sub stores its ss:// accessUrl
      // (not a URL in zod's sense), and a stricter parse 500s the whole view.
      url: z.string(),
      // Opaque per-subscription capability for the FCP-fronted URL
      // (`<origin>/api/v1/sub/<subToken>`). Sealed in this reveal-leg response like
      // the rest of the subscription. Nullish for legacy subs / rolling deploys.
      subToken: z.string().nullish(),
      /** A relay covers this key's place: only the fronted token URL is handed out (`url` is ''). */
      edgeRequired: z.boolean().optional().default(false),
      shortUuid: z.string(),
      mirrors: z.array(SubscriptionMirror),
      expiresAt: z.string().datetime().nullable(),
      trafficLimitBytes: z.number().int().nonnegative().nullable(),
      trafficUsedBytes: z.number().int().nonnegative(),
      // Live key state (additive/optional; absent or 'unknown' when the backend
      // was unreachable). `status` explains a stopped VPN (limited = over quota,
      // disabled = lapsed); resetStrategy + lastResetAt drive "resets in N days".
      status: z.enum(['active', 'disabled', 'limited', 'expired', 'unknown']).optional(),
      resetStrategy: z.enum(['NO_RESET', 'DAY', 'WEEK', 'MONTH']).optional(),
      lastResetAt: z.string().optional(),
      /**
       * Backend that issued THIS specific subscription. May differ from the
       * tier's backend if the user just switched tiers/backends, since they keep
       * the old subscription for a 24h overlap so they can re-import on all
       * devices without immediate disruption.
       */
      backend: BackendId,
      /** Node location this key is served from (the hosting instance's code +
       *  display label). Null when the instance has no location set; optional/
       *  defaulted for rolling-deploy compat. */
      location: z
        .object({ code: z.string(), label: z.string() })
        .nullable()
        .optional()
        .default(null),
      /** "Switch server" would move this key right now: its mode has another
       *  group, or its group another node and an app has fetched the key since
       *  it last moved. Absent from an older server: fall back to the backend's
       *  capability. */
      canSwitchServer: z.boolean().optional(),
      /** A Hysteria key whose UDP connection no node serves for it right now:
       *  its configuration has nothing to connect with. Optional for
       *  rolling-deploy compat. */
      udpUnavailable: z.boolean().optional().default(false),
      /** An Automatic key's ways to connect (mode ids) that no node serves
       *  right now: its app uses the others. Optional for rolling-deploy compat. */
      bundleUnavailable: z.array(z.string()).optional().default([]),
      /** The key names no server at all right now (its mode's groups serve
       *  nothing): no app can connect with it, and another connection mode is
       *  the way out. Optional for rolling-deploy compat. */
      noServers: z.boolean().optional().default(false),
      /** When this key was issued. Absent from an older server: the
       *  returning-member question then never shows. */
      issuedAt: z.string().optional(),
      /** An app that fetched this key's link was sent the app notice lately
       *  (a config whose only entries say the app can't connect): the kind of
       *  app (the format it reads) and when. Null when none was within the
       *  hint window; optional/defaulted for rolling-deploy compat. */
      appNotice: z
        .object({ family: z.enum(APP_NOTICE_FAMILIES), at: z.string().datetime() })
        .nullable()
        .optional()
        .default(null),
      /** An app that fetched this key's link lately and does not refresh its
       *  subscription by itself as it ships: its client-catalog name, and
       *  whether it can be turned on (`off`) or is by hand only (`never`). The
       *  account page tells the member to update it by hand. Null when none
       *  (an unknown app is none); optional/defaulted for rolling-deploy compat. */
      manualRefreshApp: z
        .object({ name: z.string(), refresh: z.enum(['off', 'never']) })
        .nullable()
        .optional()
        .default(null),
      devices: z.array(
        z.object({
          hwid: z.string(),
          // Display-only device metadata (never IP or user-agent). Dates are
          // plain strings, not strict .datetime(), so a backend date-format
          // change can't reject the whole account response.
          platform: z.string().optional(),
          deviceModel: z.string().optional(),
          firstSeenAt: z.string().optional(),
          lastSeenAt: z.string().optional(),
        }),
      ),
    })
    .nullable(),
  /**
   * The visitor's country (ISO-3166-1 alpha-2) as seen by the CDN this request —
   * transient, NOT stored. Prefills the "trouble connecting? try a mirror" country
   * picker so the DB can hand out a host that's reachable where they are. Null when
   * not CDN-fronted or unknown.
   */
  geoCountry: z.string().nullable().optional(),
  /**
   * `geoCountry` is on the censored-country list (the server's verdict; the
   * list itself never ships). Drives the onboarding "your main link may be
   * blocked, add a mirror link" suggestion. False when geoCountry is null.
   * Transient like geoCountry, never stored. Optional for rolling-deploy compat.
   */
  geoCountryCensored: z.boolean().optional(),
  /**
   * Server's country-based RECOMMENDATION for the connection mode: in a country
   * on the censored-country list, the mode its status-page matrix row ranks
   * best (the censorship-recommended one without a row), else the catalog
   * default (convex/lib/modeSuggestion.ts). Just the highlighted default in the picker — the
   * member's actual choice is client-side. A plain string (data-driven catalog).
   */
  suggestedModeId: z.string().nullable().optional(),
  /**
   * The picker's ranking for the member's country, most recommended first
   * (`suggestedModeId` is its first entry): the operator's Country preferences
   * the member's backend serves, else just `suggestedModeId`. The picker puts
   * these first, in this order, and marks each a step less brightly.
   * Optional for rolling-deploy compat.
   */
  suggestedModeIds: z.array(z.string()).optional().default([]),
  /** The member's stored node-location preference (a PublicConfig.locations
   *  code; null = automatic). Optional for rolling-deploy compat. */
  preferredLocation: z.string().nullable().optional().default(null),
  /** A paid gift order whose codes the member hasn't seen yet (its order ref):
   *  the SPA opens the one-time reveal for it. Optional for rolling-deploy compat. */
  pendingGiftOrderRef: z.string().nullable().optional().default(null),
  /** What a bank payment that is still clearing will buy (it takes days): the SPA
   *  says it is on its way. Optional for rolling-deploy compat. */
  pendingBankOrderKind: z.enum(['self', 'gift', 'donation']).nullable().optional().default(null),
  /** The member's own profile settings (the account page's "Advanced
   *  settings"). Defaulted for rolling-deploy compat. */
  profileSettings: ProfileSettings.optional().default({ ownResolver: false }),
});
export type AccountResponse = z.infer<typeof AccountResponse>;

/**
 * Aggregate usage trend for the member's key (the usage-panel sparkline). Read
 * live from the backend, never persisted; `null` when the backend has no usage
 * history (e.g. Outline) or the read failed. Deliberately aggregate-only — no
 * per-node/per-country breakdown (metadata minimization).
 */
export const AccountUsageResponse = z.object({
  usage: z
    .object({
      points: z.array(z.number()),
      labels: z.array(z.string()),
      total: z.number(),
    })
    .nullable(),
});
export type AccountUsageResponse = z.infer<typeof AccountUsageResponse>;

export const RegenerateRequest = z.object({
  confirm: z.literal(true),
  /** Optional node-location pick for this issuance: a PublicConfig.locations
   *  code persists the preference, 'auto'/null clears it back to automatic,
   *  absent keeps the stored preference. */
  location: z.string().nullable().optional(),
});
export type RegenerateRequest = z.infer<typeof RegenerateRequest>;

/**
 * Response of `POST /api/v1/account/regenerate` (and the same shape for the
 * first-key create): the freshly-issued key. `subscriptionUrl` is the raw
 * backend URL — plain string, NOT .url() (an Outline sub is an ss:// link and
 * the server passes the backend's value through verbatim).
 */
export const RegenerateResponse = z.object({
  subscriptionUrl: z.string(),
  shortUuid: z.string(),
});
export type RegenerateResponse = z.infer<typeof RegenerateResponse>;

/** `POST /api/v1/account/connection-mode`: persist the picked mode. */
export const ConnectionModeResponse = z.object({ ok: z.boolean(), modeId: z.string() });
export type ConnectionModeResponse = z.infer<typeof ConnectionModeResponse>;

/** `POST /api/v1/account/refresh-membership`: the member's current entitlement
 *  snapshot after a refresh (post-payment return poll). */
export const RefreshMembershipResponse = z.object({
  tierSlug: z.string(),
  tierName: z.string(),
  membershipExpiresAt: z.string().nullable(),
  isCurrent: z.boolean(),
});
export type RefreshMembershipResponse = z.infer<typeof RefreshMembershipResponse>;

/**
 * Live-ish status of the node the member's config is homed to (the SPA polls
 * this while the account page is open). `online: null` = never observed.
 * Distinguishes "the node is up but your network filters it" from an outage.
 * `load` is the location's coarse public load band (quiet/busy/crowded),
 * null when the location has no load data (or no located instances).
 */
export const NodeStatusResponse = z.object({
  node: z
    .object({
      online: z.boolean().nullable(),
      label: z.string().nullable(),
      location: z.object({ code: z.string(), label: z.string() }).nullable(),
      load: z.enum(['quiet', 'busy', 'crowded', 'unknown']).nullable(),
      checkedAt: z.string().nullable(),
      // Relay edges (docs/edges.md): refresh nudge + connection labels. Additive.
      relay: z
        .object({
          refreshSuggested: z.boolean(),
          connections: z.array(
            z.object({
              // The name the member's app shows (src/shared/entryNames.ts).
              label: z.string(),
              // The same without its form tag or spare number: one per address.
              base: z.string().optional(),
              role: z.enum(['primary', 'backup']),
              // `name` = a hostname-fronted connection (no address family).
              family: z.enum(['v4', 'v6', 'name']),
              // Where the body carries this address encrypted: the encrypted
              // entry (`… · Encrypted`), or the plain one behind it (the
              // address's own name). Absent = the address has one entry.
              entry: z.enum(['encrypted', 'plain']).optional(),
            }),
          ),
        })
        .nullable()
        .default(null),
    })
    .nullable(),
});
export type NodeStatusResponse = z.infer<typeof NodeStatusResponse>;

/**
 * Raw subscription content (the actual proxy config — vless/ss links or a
 * clash/sing-box doc) for the member to add manually. Delivered over the SEALED
 * reveal-leg channel (CDN sees ciphertext), so a member can get their config
 * WITHOUT their proxy client fetching the subscription URL through a CDN in
 * plaintext — the alternative to the public S3 mirror that keeps the HPKE sealing.
 */
export const SubscriptionContentResponse = z.object({
  content: z.string(),
  contentType: z.string(),
});
export type SubscriptionContentResponse = z.infer<typeof SubscriptionContentResponse>;

/**
 * Switch a member's subscription from one backend to the other. Free-tier users
 * land on the default-free tier of the target backend; the old subscription is
 * tombstoned with a 24h overlap so the user can re-import on all their devices
 * before the old key stops working, mirroring the regenerate UX.
 *
 * Caller must include `confirm: true` so accidental POSTs from the SPA can't
 * trigger a backend switch.
 */
export const SwitchBackendRequest = z.object({
  backend: BackendId,
  confirm: z.literal(true),
});
export type SwitchBackendRequest = z.infer<typeof SwitchBackendRequest>;

export const SwitchBackendResponse = z.object({
  subscriptionUrl: z.string(),
  shortUuid: z.string(),
  backend: BackendId,
  tier: z.object({
    slug: Slug,
    name: z.string(),
    monthlyTrafficGb: z.number(),
    deviceLimit: z.number(),
  }),
  /**
   * ISO timestamp at which the previous subscription stops working. Surface
   * this on the UI so the user knows how long they have to re-import on
   * existing devices.
   *
   * NULL when the user had no live previous subscription to tombstone
   * (e.g. they triggered switch-backend twice quickly and the second call
   * saw the row already in `state='disabled'` from the first). The SPA
   * suppresses the "old subscription works for 24 more hours" detail when
   * this is null. Fabricating a fake timestamp would be misleading.
   */
  oldSubscriptionDeletedAt: z.string().datetime().nullable(),
});
export type SwitchBackendResponse = z.infer<typeof SwitchBackendResponse>;

export const SwitchModeRequest = z.object({
  modeId: z.string(),
  confirm: z.literal(true),
});
export type SwitchModeRequest = z.infer<typeof SwitchModeRequest>;

export const SwitchModeResponse = z.object({
  subscriptionUrl: z.string(),
  shortUuid: z.string(),
  mode: z.object({ id: z.string(), label: z.string().nullable() }),
  /** ISO timestamp the previous key stops working (24h grace); null when there
   *  was no live previous subscription to tombstone (see SwitchBackendResponse). */
  oldSubscriptionDeletedAt: z.string().datetime().nullable(),
});
export type SwitchModeResponse = z.infer<typeof SwitchModeResponse>;

/** Why the member is moving servers — the closed set in ./switchServerReasons. */
export const SwitchServerReason = z.enum(SWITCH_SERVER_REASONS);
export type SwitchServerReason = z.infer<typeof SwitchServerReason>;

/** Move the member's key to a different server, keeping their connection mode. */
export const SwitchServerRequest = z.object({
  reason: SwitchServerReason,
  confirm: z.literal(true),
});
export type SwitchServerRequest = z.infer<typeof SwitchServerRequest>;

export const SwitchServerResponse = z.object({
  subscriptionUrl: z.string(),
  shortUuid: z.string(),
  /** True when the existing key simply moved (URL, traffic counter and devices
   *  all preserved); false when it had to be re-issued to reach another panel. */
  inPlace: z.boolean(),
  /** ISO timestamp the previous key stops working (24h grace); null on the
   *  in-place path, where there is no previous key to retire. */
  oldSubscriptionDeletedAt: z.string().datetime().nullable(),
});
export type SwitchServerResponse = z.infer<typeof SwitchServerResponse>;

/**
 * POST /api/v1/account/switch-location: move the key to another location
 * (a PublicConfig.locations code), keeping the member's link. Paid tiers by
 * default (`user.tier.canSwitchLocation`); a location the tier is not allowed
 * on answers `location.members_only`. The answer has the switch-server shape.
 */
export const SwitchLocationRequest = z.object({
  location: z.string().min(1).max(32),
  confirm: z.literal(true),
});
export type SwitchLocationRequest = z.infer<typeof SwitchLocationRequest>;
export const SwitchLocationResponse = SwitchServerResponse;
export type SwitchLocationResponse = SwitchServerResponse;

/**
 * Revoke one of the member's HWID devices (frees a slot under the tier's device
 * cap without a full key regenerate). The server verifies the hwid belongs to
 * the member's own current key before deleting it on the backend.
 */
export const RevokeDeviceRequest = z.object({
  hwid: z.string().min(1).max(256),
});
export type RevokeDeviceRequest = z.infer<typeof RevokeDeviceRequest>;

export const RevokeDeviceResponse = z.object({
  ok: z.literal(true),
});
export type RevokeDeviceResponse = z.infer<typeof RevokeDeviceResponse>;

/**
 * Body for `POST /api/v1/account` (anonymous free-account creation). Turnstile
 * gates it (same widget as login). `backend` is an optional preference for which
 * default-free tier (and thus backend) the account lands on, honored only when
 * `subscription.user_choice_enabled` is set; no proxy server is provisioned here.
 * `referralCode` optionally binds the new account to a referrer — an invalid
 * code never blocks creation (see `referralApplied`).
 */
export const CreateAccountRequest = z.object({
  captchaToken: z.string().min(1),
  backend: BackendId.optional(),
  referralCode: z.string().max(32).optional(),
});
export type CreateAccountRequest = z.infer<typeof CreateAccountRequest>;

/**
 * Result of creating a free account. The caller is auto-signed-in (the response
 * carries a `Set-Cookie`), so `authenticated` is always true. `accountId` is the
 * reveal-once 32-digit number (stored only as a hash; never returned again).
 * No subscription is created here: the member creates the proxy key separately
 * via `POST /api/v1/account/regenerate`.
 */
export const CreateAccountResponse = z.object({
  accountId: z.string(),
  tier: z.object({
    slug: Slug,
    name: z.string(),
    monthlyTrafficGb: z.number(),
    deviceLimit: z.number(),
    backend: BackendId,
  }),
  authenticated: z.literal(true),
  /** True when a referral code bound this account to its referrer (absent on
   *  older backends — treat as false). */
  referralApplied: z.boolean().optional(),
  // PoP sid-binding: non-secret public per-session token the client persists +
  // signs into every request. Absent for clients without the signing worker.
  popSessionToken: z.string().optional(),
});
export type CreateAccountResponse = z.infer<typeof CreateAccountResponse>;

/**
 * The member's referral card (`GET /api/v1/account/referrals`): their share
 * code + invite stats. `enabled: false` (program off) hides the whole surface;
 * `code: null` shouldn't happen (the route lazily mints) but parses. The
 * server counts at most a fixed number of referrals per state, so a figure can
 * be a lower bound: `capped` (present only then) marks those, shown as "N+".
 */
export const AccountReferralsResponse = z.object({
  enabled: z.boolean(),
  code: z.string().nullable(),
  stats: z
    .object({
      invited: z.number().int().nonnegative(),
      converted: z.number().int().nonnegative(),
      pending: z.number().int().nonnegative(),
      bonusDaysEarned: z.number().int().nonnegative(),
      capped: z
        .object({
          invited: z.boolean(),
          converted: z.boolean(),
          pending: z.boolean(),
          bonusDaysEarned: z.boolean(),
        })
        .optional(),
    })
    .nullable(),
});
export type AccountReferralsResponse = z.infer<typeof AccountReferralsResponse>;

/**
 * The member's enrolled passkeys (optional alternative login). Masked: only
 * non-secret display fields — never the public key or signature counter.
 */
export const PasskeyEntry = z.object({
  id: z.string(),
  deviceLabel: z.string().nullable(),
  aaguid: z.string().nullable(),
  lastUsedAt: z.string().nullable(),
  createdAt: z.string(),
});
export type PasskeyEntry = z.infer<typeof PasskeyEntry>;

export const PasskeyListResponse = z.object({ passkeys: z.array(PasskeyEntry) });
export type PasskeyListResponse = z.infer<typeof PasskeyListResponse>;

/**
 * "Where are you connecting from?" (sealed; convex/memberCountry.ts). `applies`
 * is false for a key whose mode has no country (privacy family): the control is
 * hidden. `choice`: a listed country, `ZZ` ("Somewhere else") or null
 * (Automatic). `guess`: on Automatic with detection on, the country guessed from
 * the connection (epoch ms first and last seen). `effective`: what is used.
 */
export const ConnectionRegionResponse = z.object({
  applies: z.boolean(),
  choice: z.string().nullable(),
  guess: z.object({ country: z.string(), firstAt: z.number(), lastAt: z.number() }).nullable(),
  effective: z.string().nullable(),
  source: z.enum(['choice', 'guess', 'none']),
  options: z.array(z.string()),
  detect: z.boolean(),
  /** A guess is forgotten about this many days after it was last seen. */
  stickyDays: z.number(),
  /**
   * On Automatic, with their own country choice mapped to an exit location
   * while the key is elsewhere: that location's label, for the one-time move
   * (POST account/move-to-exit). Optional for rolling-deploy compat.
   */
  exit: z.object({ label: z.string() }).nullable().optional().default(null),
  /**
   * Sign-up only (`?mode=`, before the first key): per answer the question
   * offers (`ZZ` included), the mode to suggest, the ranking it heads (like
   * the account view's `suggestedModeIds`) and the location codes Automatic
   * tries first (empty: least loaded). Optional for deploy skew.
   */
  suggestions: z
    .record(
      z.string(),
      z.object({
        modeId: z.string(),
        modeIds: z.array(z.string()).optional().default([]),
        locations: z.array(z.string()),
      }),
    )
    .optional()
    .default({}),
});
export type ConnectionRegionResponse = z.infer<typeof ConnectionRegionResponse>;

/** POST /api/v1/account/profile-settings: every setting, as the member wants it. */
export const ProfileSettingsRequest = ProfileSettings;
export const ProfileSettingsResponse = z.object({ profileSettings: ProfileSettings });
export type ProfileSettingsResponse = z.infer<typeof ProfileSettingsResponse>;

/**
 * `POST /api/v1/account/delete`: delete the signed-in member's account (FCP
 * account, backend users, mirrors and everything tied to it; docs/privacy.md
 * § "Deleting an account"). Needs a member session signed in within the last
 * few minutes (like the account number rotation), never a token. `confirm` is a
 * fixed string the SPA sends only after the member typed the confirm word in
 * their language. With a current paid membership the request is refused (409
 * `account.delete_paid_membership`) unless `acknowledgePaidMembership` is true.
 */
export { ACCOUNT_DELETE_CONFIRM };
export const AccountDeleteRequest = z.object({
  confirm: z.literal(ACCOUNT_DELETE_CONFIRM),
  acknowledgePaidMembership: z.boolean().optional(),
});
export type AccountDeleteRequest = z.infer<typeof AccountDeleteRequest>;

/** The account is locked and signed out at once; the rest finishes in the background. */
export const AccountDeleteResponse = z.object({ ok: z.literal(true) });
export type AccountDeleteResponse = z.infer<typeof AccountDeleteResponse>;
