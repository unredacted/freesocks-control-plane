/**
 * Centralized TanStack Query factories. Every page-level data fetch goes
 * through one of these so:
 *   - Cache keys are typed and stable across the SPA
 *   - `queryClient.invalidateQueries({ queryKey: queryKeys.account })` works
 *     reliably from anywhere (mutations, post-payment refresh, etc.)
 *   - We have one place to tune `staleTime` per endpoint
 */
import { createQuery, createInfiniteQuery } from '@tanstack/svelte-query';
import { z } from 'zod';
import { apiClient } from './api';
import { AuthMeResponse, PublicConfig } from '../../shared/contracts/auth';
import { DirectCoinsResponse } from '../../shared/contracts/billing';
import {
  AccountResponse,
  AccountUsageResponse,
  AccountReferralsResponse,
  ConnectionRegionResponse,
  NodeStatusResponse,
  PasskeyListResponse,
  ProfileSettingsResponse,
  SubscriptionContentResponse,
  type ProfileSettings,
} from '../../shared/contracts/account';
import {
  AdminListResponse,
  AdminCredentialsResponse,
  AdminStatusSummary,
  AdminUserBackendState,
  AppSettingsRecord,
  AuditEntry,
  BackendServerAdmin,
  ClientAdmin,
  ClientGuidanceResponse,
  MirrorProviderAdmin,
  MirrorSyncResponse,
  type MirrorCopyState,
  AdminConnectionModesResponse,
  RemnawaveNodeStatsResponse,
  RemnawaveLoggingLastCheckResponse,
  AdminAlertsConfig,
  AdminTelegramConfig,
  AdminCensoredCountries,
  AdminMemberCountry,
  AdminAnalyticsConfig,
  AdminTemplateDns,
  AdminReferralConfig,
  TierAdmin,
  UserAdmin,
} from '../../shared/contracts/admin';
import { ConfigDonationsResponse } from '../../shared/contracts/configDonations';
import { ListTokensResponse } from '../../shared/contracts/tokens';
import { AdminAuthStatus } from '../../shared/contracts/auth';
import { RateLimitListResponse } from '../../shared/contracts/rateLimits';
import { MembershipCodePage, PurchasedCodesResponse } from '../../shared/contracts/membershipCodes';
import {
  AdminBillingOverview,
  AdminBillingRevenue,
  OrderStatusResponse,
} from '../../shared/contracts/billing';
import {
  AdminDiagnosticsConfig,
  AdminReturnQuestionSummary,
  AdminTelemetrySummary,
  TelemetryContextResponse,
} from '../../shared/contracts/telemetry';
import {
  AdminStatusIncidentsResponse,
  AdminStatusPageConfig,
  PublicStatusResponse,
} from '../../shared/contracts/status';

// --- Cache keys --------------------------------------------------------------

export const queryKeys = {
  me: ['me'] as const,
  config: ['config'] as const,
  account: ['account'] as const,
  subscriptionContent: ['subscription', 'content'] as const,
  adminAuthStatus: ['admin', 'auth-status'] as const,
  adminStatus: ['admin', 'status'] as const,
  adminAdmins: ['admin', 'admins'] as const,
  adminCredentials: (adminId: string) => ['admin', 'admins', adminId, 'credentials'] as const,
  adminTiers: ['admin', 'tiers'] as const,
  adminUsers: (q: string, status = '', tier = '', drift = false) =>
    ['admin', 'users', q, status, tier, drift] as const,
  adminUserBackendState: (userId: string) => ['admin', 'users', userId, 'backend-state'] as const,
  adminMemberCountry: (userId: string) => ['admin', 'users', userId, 'member-country'] as const,
  adminTokens: ['admin', 'tokens'] as const,
  adminAudit: ['admin', 'audit'] as const,
  adminSettings: ['admin', 'settings'] as const,
  adminBackendServers: ['admin', 'backend-servers'] as const,
  adminNodeStats: ['admin', 'remnawave', 'node-stats'] as const,
  adminLoggingLastCheck: ['admin', 'remnawave', 'logging-last-check'] as const,
  adminConnectionModes: ['admin', 'connection-modes'] as const,
  adminMirrorProviders: ['admin', 'mirror-providers'] as const,
  adminMirrorSync: ['admin', 'mirror-sync'] as const,
  adminConfigDonations: ['admin', 'config-donations'] as const,
  adminClients: ['admin', 'clients'] as const,
  adminClientGuidance: ['admin', 'client-guidance'] as const,
  adminRateLimits: ['admin', 'rate-limits'] as const,
  adminMembershipCodes: (status: string) => ['admin', 'membership-codes', status] as const,
  adminBilling: (status: string) => ['admin', 'billing', status] as const,
  billingOrder: (ref: string) => ['billing', 'order', ref] as const,
  billingCoins: ['billing', 'coins'] as const,
  accountCodes: ['account', 'codes'] as const,
  accountUsage: ['account', 'usage'] as const,
  telemetryContext: ['account', 'telemetry-context'] as const,
  adminTelemetryConfig: ['admin', 'telemetry', 'config'] as const,
  adminReturnQuestion: ['admin', 'telemetry', 'return-question'] as const,
  adminTelemetrySummary: (range: string) => ['admin', 'telemetry', 'summary', range] as const,
  adminBillingRevenue: (range: string) => ['admin', 'billing-revenue', range] as const,
  adminTelemetryEvents: ['admin', 'telemetry', 'events'] as const,
  nodeStatus: ['account', 'node-status'] as const,
  connectionRegion: ['account', 'connection-region'] as const,
  passkeys: ['account', 'passkeys'] as const,
  networkStatus: ['network-status'] as const,
  adminStatusPage: ['admin', 'status-page'] as const,
  adminStatusIncidents: ['admin', 'status-incidents'] as const,
  accountReferrals: ['account', 'referrals'] as const,
  adminReferralConfig: ['admin', 'referral-config'] as const,
  adminAnalytics: ['admin', 'analytics'] as const,
  adminAlerts: ['admin', 'alerts'] as const,
  adminTemplateDns: ['admin', 'template-dns'] as const,
  adminTelegram: ['admin', 'telegram'] as const,
  adminCensoredCountries: ['admin', 'censored-countries'] as const,
};

// --- Public surface ----------------------------------------------------------

/**
 * Current user identity. Treated as fresh for 60s; in practice the only thing
 * that changes mid-session is tier membership after a payment, and the focus
 * refetch + explicit refresh button cover that.
 */
export const meQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.me,
    queryFn: () =>
      // Endpoint always succeeds and returns `{authenticated: false}` for
      // anonymous callers, so no swallowing here — and a NETWORK failure must
      // THROW (error state with the last-known identity kept), never map to
      // unauthenticated: that flashed "Sign in" at a signed-in member offline
      // (and skipped the PoP prewarm).
      apiClient.get('/api/v1/me', AuthMeResponse),
    staleTime: 60_000,
  }));

/**
 * Public config (member portal URLs, Cap captcha site key, environment, backend
 * toggles). Most fields are env-var driven and only change on redeploy, but
 * the backend toggles are admin-editable at runtime, so we set staleTime to
 * 5 min instead of Infinity, bounding the worst-case client staleness after an
 * admin flips a toggle (publicConfig is read straight from Convex - there is no
 * server-side cache in front of it).
 */
export const configQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.config,
    queryFn: () => apiClient.get('/api/v1/config', PublicConfig),
    staleTime: 5 * 60_000,
  }));

/**
 * The public network-status page (/status): per-location online + load bands,
 * the censorship matrix, and operator-published incidents. Anonymous-safe.
 * Polled at 60s while open; the underlying stats are cron-quantized to 10 min,
 * so faster polling would only re-read the same snapshot.
 */
export const networkStatusQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.networkStatus,
    queryFn: () => apiClient.get('/api/v1/status', PublicStatusResponse),
    staleTime: 30_000,
    refetchInterval: 60_000,
  }));

// --- Member surface ----------------------------------------------------------

/**
 * Member account view. `enabled` is optional so callers that may render while
 * still anonymous (e.g. /get-account before sign-up completes) can gate the
 * fetch and avoid a spurious 401; /account just calls `accountQuery()`.
 */
export const accountQuery = (enabled?: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.account,
    queryFn: () => apiClient.get('/api/v1/account', AccountResponse),
    // The traffic counter (trafficUsedBytes) rides on this query; the usage graph
    // on accountUsageQuery. Both are pinned to the SAME 60s cadence (staleTime +
    // focused refetchInterval) and co-invalidated together, so the two traffic
    // surfaces move in lockstep. (Each is a live read from a DIFFERENT Remnawave
    // endpoint, so their underlying freshness can still differ regardless of
    // client cadence.)
    staleTime: 60_000,
    refetchInterval: 60_000,
    ...(enabled ? { enabled: enabled() } : {}),
  }));

/**
 * Aggregate usage trend for the member's key (the usage-backend sparkline). Lazy:
 * only fetched while `enabled()` (the backend is open), so it doesn't add a live
 * backend call to every account view. Pinned to the SAME 60s cadence as
 * accountQuery (staleTime + focused refetchInterval) so the usage graph and the
 * traffic counter refresh together; the timer only runs while the backend is mounted.
 */
export const accountUsageQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.accountUsage,
    queryFn: () => apiClient.get('/api/v1/account/usage', AccountUsageResponse),
    staleTime: 60_000,
    refetchInterval: 60_000,
    enabled: enabled(),
  }));

/**
 * Live-ish online/offline status of the node the member's config is homed to.
 * Polls while `enabled()` (a subscription exists and the page is mounted) so a
 * member can tell "the node is up but my network filters it" from an outage.
 * The 30s cadence is the LIVE surface; the server refreshes its shared snapshot
 * at most once per minute per instance, so polling cost doesn't scale with
 * members. Errors degrade silently (the badge just shows unknown).
 */
export const nodeStatusQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.nodeStatus,
    queryFn: () => apiClient.get('/api/v1/account/node-status', NodeStatusResponse),
    staleTime: 25_000,
    refetchInterval: 30_000,
    enabled: enabled(),
    retry: false,
  }));

/** "Where are you connecting from?": the member's own answer and the choices. */
export const connectionRegionQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.connectionRegion,
    queryFn: () => apiClient.get('/api/v1/account/connection-region', ConnectionRegionResponse),
    staleTime: 5 * 60_000,
    enabled: enabled(),
    retry: false,
  }));

/**
 * The same view before the first key exists (sign-up): judged for the mode the
 * member picked (`?mode=`), so the country question shows only for a mode that
 * holds a country. The server ignores it once a key exists.
 *
 * Keyed by the mode's FAMILY, not the mode: the answer depends on the mode only
 * through its family (memberCountry.memberViewOf, familyOfMode; the per-country
 * suggestions do not read it). Keyed by the mode, every pick of another mode
 * of the same family refetched the view, and while it loaded the question (and
 * with it the member's country) left the page; had that fetch failed, the first
 * key went out with no country at all. An unknown family keys by the mode.
 */
export const signupRegionQuery = (
  mode: () => string | null,
  family: () => string | null | undefined,
  enabled: () => boolean,
) =>
  createQuery(() => ({
    queryKey: [
      ...queryKeys.connectionRegion,
      'family',
      family() ?? `mode:${mode() ?? ''}`,
    ] as const,
    queryFn: () =>
      apiClient.get(
        `/api/v1/account/connection-region?mode=${encodeURIComponent(mode() ?? '')}`,
        ConnectionRegionResponse,
      ),
    staleTime: 5 * 60_000,
    enabled: enabled() && !!mode(),
    retry: false,
  }));

export const setConnectionRegion = (region: string | null) =>
  apiClient.post('/api/v1/account/connection-region', { region }, ConnectionRegionResponse);

/** Save the member's own profile settings (the account page's Advanced settings). */
export const setProfileSettings = (settings: ProfileSettings) =>
  apiClient.post('/api/v1/account/profile-settings', settings, ProfileSettingsResponse);

/**
 * Raw subscription content (the proxy config), delivered SEALED. Lazy: only
 * fetched while `enabled()` (the RawConfig viewer is open), so the config isn't
 * pulled for every account view - it's a deliberate, on-demand reveal.
 */
export const subscriptionContentQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.subscriptionContent,
    queryFn: () => apiClient.get('/api/v1/subscription/content', SubscriptionContentResponse),
    enabled: enabled(),
    staleTime: 60_000,
  }));

/**
 * The member's enrolled passkeys (optional alternative login). Enabled only when
 * `enabled()` is true (the Security tab is mounted + authenticated), so it doesn't
 * fire for anonymous or unrelated views.
 */
export const passkeysQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.passkeys,
    queryFn: () => apiClient.get('/api/v1/account/passkeys', PasskeyListResponse),
    enabled: enabled(),
    staleTime: 30_000,
  }));

/**
 * The member's referral card (share code + invite stats). Fetched lazily by
 * callers that render the card (the account page gates it on
 * `config.referrals.enabled`).
 */
export const accountReferralsQuery = (enabled?: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.accountReferrals,
    queryFn: () => apiClient.get('/api/v1/account/referrals', AccountReferralsResponse),
    enabled: enabled ? enabled() : true,
    staleTime: 60_000,
  }));

/** Admin referral-program config (the Admin → Billing "Referrals" card). */
export const adminReferralConfigQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminReferralConfig,
    queryFn: () => apiClient.get('/api/v1/admin/referrals/config', AdminReferralConfig),
    staleTime: 60_000,
  }));

/** Admin analytics-origin config (Umami URL + website id — admin-only, never
 *  in /api/v1/config, so the Settings card can't read it from configQuery). */
export const adminAnalyticsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminAnalytics,
    queryFn: () => apiClient.get('/api/v1/admin/analytics', AdminAnalyticsConfig),
    staleTime: 60_000,
  }));

/** The DNS resolvers named in members' app configs, and their defaults. */
export const adminTemplateDnsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminTemplateDns,
    queryFn: () => apiClient.get('/api/v1/admin/template-dns', AdminTemplateDns),
    staleTime: 60_000,
  }));

/** Telegram gift shop settings + the webhook's state at Telegram (no secrets). */
export const adminTelegramQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminTelegram,
    queryFn: () => apiClient.get('/api/v1/admin/telegram', AdminTelegramConfig),
    staleTime: 60_000,
  }));

/** Operator alerts (opt-in webhook; the view carries no secret). */
export const adminAlertsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminAlerts,
    queryFn: () => apiClient.get('/api/v1/admin/alerts', AdminAlertsConfig),
    staleTime: 60_000,
  }));

/** The censored-country list (Settings), in order. */
export const adminCensoredCountriesQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminCensoredCountries,
    queryFn: () => apiClient.get('/api/v1/admin/censored-countries', AdminCensoredCountries),
    staleTime: 60_000,
  }));

/**
 * The telemetry consent block's context (which fields this deployment collects
 * + the CDN's editable prefill). Fetched lazily - only while a switch-server /
 * report-issue dialog is actually open.
 */
export const telemetryContextQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.telemetryContext,
    queryFn: () =>
      apiClient.get('/api/v1/account/telemetry-context?submission=hpke', TelemetryContextResponse),
    staleTime: 60_000,
    enabled: enabled(),
  }));

export const adminTelemetryConfigQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminTelemetryConfig,
    queryFn: () => apiClient.get('/api/v1/admin/telemetry', AdminDiagnosticsConfig),
    staleTime: 60_000,
  }));

/** The returning-member question's totals (Admin → Telemetry). */
export const adminReturnQuestionQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminReturnQuestion,
    queryFn: () =>
      apiClient.get('/api/v1/admin/telemetry/return-question', AdminReturnQuestionSummary),
    staleTime: 60_000,
  }));

/** Either a trailing window ending now, or an explicit custom date range. */
export type TelemetryRange =
  { kind: 'window'; windowMs: number } | { kind: 'range'; fromMs: number; toMs: number };

const rangeQs = (r: TelemetryRange): string =>
  r.kind === 'window' ? `window=${r.windowMs}` : `from=${r.fromMs}&to=${r.toMs}`;

export const adminTelemetrySummaryQuery = (range: () => TelemetryRange) =>
  createQuery(() => {
    const qs = rangeQs(range());
    return {
      queryKey: queryKeys.adminTelemetrySummary(qs),
      queryFn: () => apiClient.get(`/api/v1/admin/telemetry/summary?${qs}`, AdminTelemetrySummary),
      staleTime: 30_000,
    };
  });

export const adminBillingRevenueQuery = (range: () => TelemetryRange) =>
  createQuery(() => {
    const qs = rangeQs(range());
    return {
      queryKey: queryKeys.adminBillingRevenue(qs),
      queryFn: () => apiClient.get(`/api/v1/admin/billing/revenue?${qs}`, AdminBillingRevenue),
      staleTime: 30_000,
    };
  });

/**
 * Poll a billing order after the payment redirect returns to /account?order=ref.
 * The ONLY polling query in the SPA: `refetchInterval` keeps firing (4s) until a
 * terminal status, since crypto `confirming` can take minutes; once a minute for
 * a bank payment, which takes days. Disabled when
 * there's no ref. `retry: false` so a 404 (ref not theirs / unknown) surfaces
 * immediately instead of hammering.
 */
export const billingOrderQuery = (refGetter: () => string | null) =>
  createQuery(() => {
    const ref = refGetter();
    return {
      queryKey: queryKeys.billingOrder(ref ?? ''),
      enabled: !!ref,
      queryFn: () =>
        apiClient.get(
          `/api/v1/billing/order/${encodeURIComponent(ref as string)}`,
          OrderStatusResponse,
        ),
      refetchInterval: (query: { state: { data?: { status?: string }; status?: string } }) => {
        // Stop on terminal statuses AND on error: a stale/forged ref otherwise
        // polls the sealed member endpoint every 4s forever.
        if (query.state.status === 'error') return false;
        const s = query.state.data?.status;
        if (s === 'paid' || s === 'failed' || s === 'expired' || s === 'underpaid') return false;
        // A direct-checkout payer sits on this page while they go and pay (can
        // be an hour): poll gently until a payment is seen.
        if ((query.state.data as { bankPayment?: boolean } | undefined)?.bankPayment) return 60_000;
        const direct = (query.state.data as { payment?: unknown } | undefined)?.payment;
        return direct && s === 'pending' ? 10_000 : 4000;
      },
      staleTime: 0,
      retry: false,
    };
  });

/**
 * The direct NOWPayments coin picker (public; the anonymous donate page uses it
 * too). Fetched only when direct checkout is on: the list can be long, so it
 * stays out of the public config bootstrap.
 */
export const directCoinsQuery = (enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.billingCoins,
    enabled: enabled(),
    queryFn: () => apiClient.get('/api/v1/billing/coins', DirectCoinsResponse),
    staleTime: 5 * 60_000,
  }));

/**
 * Gift codes the member has purchased (masked: prefix + status). For the "codes
 * you've bought" backend; gated so it isn't fetched while still anonymous.
 */
export const accountCodesQuery = (enabled?: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.accountCodes,
    queryFn: async () =>
      (await apiClient.get('/api/v1/account/codes', PurchasedCodesResponse)).codes,
    staleTime: 30_000,
    ...(enabled ? { enabled: enabled() } : {}),
  }));

// --- Admin surface -----------------------------------------------------------

export const adminAuthStatusQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminAuthStatus,
    queryFn: () => apiClient.get('/api/admin/auth/status', AdminAuthStatus),
    staleTime: 0, // re-fetch after bootstrap completes
  }));

export const adminStatusQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminStatus,
    queryFn: () => apiClient.get('/api/v1/admin/status', AdminStatusSummary),
    staleTime: 15_000,
    // The user/session figures are maintained counters (live to the last
    // transition), so polling is cheap: O(1) reads + the small admin tables.
    refetchInterval: 30_000,
  }));

export const adminTiersQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminTiers,
    queryFn: async () => {
      const result = await apiClient.get(
        '/api/v1/admin/tiers',
        z.object({ tiers: z.array(TierAdmin) }),
      );
      return result.tiers;
    },
    staleTime: 30_000,
  }));

export const adminAdminsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminAdmins,
    queryFn: async () => (await apiClient.get('/api/v1/admin/admins', AdminListResponse)).admins,
    staleTime: 15_000,
  }));

/** An admin's passkeys - fetched lazily (only when a row is expanded). */
export const adminCredentialsQuery = (adminId: () => string | null, enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.adminCredentials(adminId() ?? ''),
    queryFn: async () =>
      (
        await apiClient.get(
          `/api/v1/admin/admins/credentials/${encodeURIComponent(adminId()!)}`,
          AdminCredentialsResponse,
        )
      ).credentials,
    enabled: enabled() && !!adminId(),
    staleTime: 10_000,
  }));

// P1-16: paginated via createInfiniteQuery so the admin can "Load more" instead
// of silently seeing only the first page. A targeted search (q set) returns one
// page with nextCursor:null, so the button only appears on the unfiltered browse.
const UsersPage = z.object({ users: z.array(UserAdmin), nextCursor: z.string().nullable() });
export interface AdminUserFilters {
  q: string;
  status: string;
  tier: string;
  drift: boolean;
}
export const adminUsersQuery = (filtersRef: () => AdminUserFilters) =>
  createInfiniteQuery(() => {
    const { q, status, tier, drift } = filtersRef();
    return {
      // Same ['admin','users', ...] prefix, so existing prefix invalidations
      // still hit every filter combination.
      queryKey: queryKeys.adminUsers(q, status, tier, drift),
      initialPageParam: undefined as string | undefined,
      queryFn: ({ pageParam }: { pageParam: string | undefined }) => {
        const params = new URLSearchParams();
        if (q) params.set('q', q);
        if (status) params.set('status', status);
        if (tier) params.set('tier', tier);
        if (drift) params.set('drift', 'true');
        if (pageParam) params.set('cursor', pageParam);
        const qs = params.toString();
        return apiClient.get(`/api/v1/admin/users${qs ? `?${qs}` : ''}`, UsersPage);
      },
      getNextPageParam: (last: z.infer<typeof UsersPage>) => last.nextCursor ?? undefined,
      staleTime: 30_000,
    };
  });

/**
 * Live backend state for ONE user (the admin per-user detail expander). Lazy:
 * only fetched while `enabled()` (a row is expanded), so the users list stays a
 * cheap DB read and no live backend call rides on browsing.
 */
export const adminUserBackendStateQuery = (userId: () => string, enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.adminUserBackendState(userId()),
    queryFn: () =>
      apiClient.get(`/api/v1/admin/users/${userId()}/backend-state`, AdminUserBackendState),
    staleTime: 15_000,
    enabled: enabled() && !!userId(),
  }));

/** Where a member connects from (sealed; Admin -> Users -> Live details). */
export const adminMemberCountryQuery = (userId: () => string, enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: queryKeys.adminMemberCountry(userId()),
    queryFn: () => apiClient.get(`/api/v1/admin/member-country/${userId()}`, AdminMemberCountry),
    staleTime: 15_000,
    enabled: enabled() && !!userId(),
  }));

export const adminTokensQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminTokens,
    queryFn: async () => {
      const result = await apiClient.get('/api/v1/admin/tokens', ListTokensResponse);
      return result.tokens;
    },
    staleTime: 30_000,
  }));

/**
 * Audit log uses createInfiniteQuery so the "Load more" button can fetch each
 * page lazily and we accumulate them in `data.pages`. Server uses opaque
 * keyset cursors (created_at, id), echoed back as `nextCursor`.
 */
const AuditPage = z.object({
  entries: z.array(AuditEntry),
  nextCursor: z.string().nullable(),
});
export interface AuditFilters {
  target?: { type: string; id: string };
  action: string;
  actorType: string;
  /** Epoch-ms lower bound as a string ('' = none); the UI derives it from a date. */
  since: string;
}
export const adminAuditQuery = (filtersRef: () => AuditFilters) =>
  createInfiniteQuery(() => {
    const { action, actorType, since, target } = filtersRef();
    return {
      // Same ['admin','audit'] prefix so prefix invalidations still hit every
      // filter combination (mirrors adminUsersQuery).
      queryKey: [...queryKeys.adminAudit, action, actorType, since, target],
      initialPageParam: undefined as string | undefined,
      queryFn: ({ pageParam }: { pageParam: string | undefined }) => {
        const params = new URLSearchParams();
        if (target) {
          params.set('targetType', target.type);
          params.set('targetId', target.id);
        }
        if (action) params.set('action', action);
        if (actorType) params.set('actorType', actorType);
        if (since) params.set('since', since);
        if (pageParam) params.set('cursor', pageParam);
        const qs = params.toString();
        return apiClient.get(`/api/v1/admin/audit${qs ? `?${qs}` : ''}`, AuditPage);
      },
      getNextPageParam: (last: z.infer<typeof AuditPage>) => last.nextCursor ?? undefined,
      staleTime: 30_000,
    };
  });

/**
 * The newest audit rows about a few things at once (a provider account and its
 * locations): one read per thing through the by-target index, merged newest
 * first and cut to `take`. Same ['admin','audit'] prefix as the Audit log.
 */
export const targetAuditQuery = (
  targetsRef: () => readonly { type: string; id: string }[],
  take = 8,
) =>
  createQuery(() => {
    const targets = targetsRef();
    return {
      queryKey: [
        ...queryKeys.adminAudit,
        'targets',
        take,
        ...targets.map((t) => `${t.type}:${t.id}`),
      ],
      enabled: targets.length > 0,
      queryFn: async () => {
        const pages = await Promise.all(
          targets.map((t) =>
            apiClient.get(
              `/api/v1/admin/audit?${new URLSearchParams({ targetType: t.type, targetId: t.id, limit: String(take) })}`,
              AuditPage,
            ),
          ),
        );
        return pages
          .flatMap((p) => p.entries)
          .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
          .slice(0, take);
      },
      staleTime: 30_000,
    };
  });

/**
 * Global admin-editable settings (outline.enabled, default_backend, etc.).
 * Used by AdminSettings.svelte for the form, and by the public surface
 * (/get-account chooser, AppHeader nudges) to read the toggles. Read straight from
 * Convex (no server-side cache); client-side we set staleTime to 60s so admin edits
 * propagate quickly across tabs.
 */
const SettingsResponse = z.object({ settings: AppSettingsRecord });
export const appSettingsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminSettings,
    queryFn: async () => {
      const result = await apiClient.get('/api/v1/admin/settings', SettingsResponse);
      return result.settings;
    },
    staleTime: 60_000,
  }));

/**
 * Registered backend instances (Remnawave, Outline, ...). Used by
 * Servers -> Backends (routes/admin/servers/BackendsPage.svelte) for CRUD.
 */
const BackendServersListResponse = z.object({ servers: z.array(BackendServerAdmin) });
export const adminBackendServersQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminBackendServers,
    queryFn: async () => {
      const result = await apiClient.get(
        '/api/v1/admin/backend-servers',
        BackendServersListResponse,
      );
      return result.servers;
    },
    staleTime: 30_000,
  }));

/** Per-placement node-load snapshots (the node-placement picker's input), shown
 *  read-only in the admin CMS. Refreshed by the backend-healthcheck cron
 *  (~10 min), so a short staleTime is fine. Shape declared in
 *  `shared/contracts/admin.ts` (RemnawaveNodeStatsResponse). */
export const adminNodeStatsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminNodeStats,
    queryFn: () => apiClient.get('/api/v1/admin/remnawave/node-stats', RemnawaveNodeStatsResponse),
    staleTime: 60_000,
  }));

/** The newest Node logging privacy check (the hourly `logging-privacy` cron or an
 *  admin's Check / Apply), as counts + a time. Shape declared in
 *  `shared/contracts/admin.ts` (RemnawaveLoggingLastCheckResponse). */
export const adminLoggingLastCheckQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminLoggingLastCheck,
    queryFn: () =>
      apiClient.get(
        '/api/v1/admin/remnawave/logging-last-check',
        RemnawaveLoggingLastCheckResponse,
      ),
    staleTime: 60_000,
  }));

/** The admin view of the connection-mode catalog: families + their leaf
 *  sub-modes with copy, the `enabled` toggle, and `bound`. Distinct from
 *  publicConfig.connectionModes, which OMITS disabled entries — an operator must
 *  still be able to see and edit a mode they have switched off. */
export const adminConnectionModesQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminConnectionModes,
    queryFn: () => apiClient.get('/api/v1/admin/connection-modes', AdminConnectionModesResponse),
    staleTime: 30_000,
  }));

/** Admin Status page: the censorship matrix + load thresholds editor state. */
export const adminStatusPageQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminStatusPage,
    queryFn: () => apiClient.get('/api/v1/admin/status/page', AdminStatusPageConfig),
    staleTime: 60_000,
  }));

/** Admin Status page: the incident list (newest-first, bounded). */
export const adminStatusIncidentsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminStatusIncidents,
    queryFn: () => apiClient.get('/api/v1/admin/status/incidents', AdminStatusIncidentsResponse),
    staleTime: 30_000,
  }));

/**
 * Mirror sync for Admin -> Storage: the summary plus per-copy detail, paged,
 * optionally by state. Polls like the dashboard (the summary is maintained
 * counts + bounded reads).
 */
export const adminMirrorSyncQuery = (stateRef: () => MirrorCopyState | null) =>
  createInfiniteQuery(() => {
    const state = stateRef();
    return {
      queryKey: [...queryKeys.adminMirrorSync, state],
      initialPageParam: undefined as string | undefined,
      queryFn: ({ pageParam }: { pageParam: string | undefined }) => {
        const params = new URLSearchParams();
        if (state) params.set('state', state);
        if (pageParam) params.set('cursor', pageParam);
        const qs = params.toString();
        return apiClient.get(`/api/v1/admin/mirror-sync${qs ? `?${qs}` : ''}`, MirrorSyncResponse);
      },
      getNextPageParam: (last: MirrorSyncResponse) =>
        last.isDone ? undefined : last.continueCursor,
      staleTime: 15_000,
      refetchInterval: 30_000,
    };
  });

/** S3 mirror providers (subscription mirrors) for the AdminStorage CMS page. */
const MirrorProvidersListResponse = z.object({ providers: z.array(MirrorProviderAdmin) });
export const adminMirrorProvidersQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminMirrorProviders,
    queryFn: async () => {
      const result = await apiClient.get(
        '/api/v1/admin/mirror-providers',
        MirrorProvidersListResponse,
      );
      return result.providers;
    },
    staleTime: 30_000,
  }));

/** Keys given to outside platforms. Read again sooner while one is on its way in or out. */
export const adminConfigDonationsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminConfigDonations,
    queryFn: () => apiClient.get('/api/v1/admin/config-donations', ConfigDonationsResponse),
    staleTime: 10_000,
    refetchInterval: (q) =>
      q.state.data?.configs.some(
        (c) => c.state === 'issuing' || c.state === 'submitting' || c.state === 'withdrawing',
      )
        ? 10_000
        : 60_000,
  }));

/** Recommended client apps (the CMS "set up your app" catalog) for AdminClients. */
const ClientsListResponse = z.object({ clients: z.array(ClientAdmin) });
export const adminClientsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminClients,
    queryFn: async () => {
      const result = await apiClient.get('/api/v1/admin/clients', ClientsListResponse);
      return result.clients;
    },
    staleTime: 30_000,
  }));

/** The "Not recommended" app group's wording (overrides + English defaults). */
export const adminClientGuidanceQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminClientGuidance,
    queryFn: () => apiClient.get('/api/v1/admin/client-guidance', ClientGuidanceResponse),
    staleTime: 30_000,
  }));

/** W2: admin-tunable rate-limit policies. */
export const adminRateLimitsQuery = () =>
  createQuery(() => ({
    queryKey: queryKeys.adminRateLimits,
    queryFn: async () => {
      const result = await apiClient.get('/api/v1/admin/rate-limits', RateLimitListResponse);
      return result.policies;
    },
    staleTime: 30_000,
  }));

/** Billing: the config + recent orders for the AdminBilling page. */
export const adminBillingQuery = (statusRef: () => string) =>
  createInfiniteQuery(() => {
    const status = statusRef();
    return {
      queryKey: queryKeys.adminBilling(status),
      initialPageParam: undefined as string | undefined,
      queryFn: ({ pageParam }: { pageParam: string | undefined }) => {
        const params = new URLSearchParams();
        if (status) params.set('status', status);
        if (pageParam) params.set('cursor', pageParam);
        const qs = params.toString();
        return apiClient.get(`/api/v1/admin/billing${qs ? `?${qs}` : ''}`, AdminBillingOverview);
      },
      getNextPageParam: (last: z.infer<typeof AdminBillingOverview>) =>
        last.nextCursor ?? undefined,
      staleTime: 30_000,
    };
  });

/**
 * W4: minted membership codes (masked), optionally filtered by status.
 * Paginated via createInfiniteQuery (mirrors adminUsersQuery / adminAuditQuery)
 * so the admin can "Load more" instead of silently seeing only the first page.
 * Server uses an opaque keyset cursor over `_creationTime`, echoed as nextCursor.
 */
export const adminMembershipCodesQuery = (statusRef: () => string) =>
  createInfiniteQuery(() => {
    const status = statusRef();
    return {
      queryKey: queryKeys.adminMembershipCodes(status),
      initialPageParam: undefined as string | undefined,
      queryFn: ({ pageParam }: { pageParam: string | undefined }) => {
        const params = new URLSearchParams();
        if (status) params.set('status', status);
        if (pageParam) params.set('cursor', pageParam);
        const qs = params.toString();
        return apiClient.get(
          `/api/v1/admin/membership-codes${qs ? `?${qs}` : ''}`,
          MembershipCodePage,
        );
      },
      getNextPageParam: (last: z.infer<typeof MembershipCodePage>) => last.nextCursor ?? undefined,
      staleTime: 30_000,
    };
  });
