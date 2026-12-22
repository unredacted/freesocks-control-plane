import { z } from 'zod';

/**
 * Config donations (docs/config-donations.md): keys FCP issues and hands to an
 * outside platform, which passes them on to its own users. Not to be confused
 * with money donations (`billing.ts`).
 *
 * Nothing here ever carries a share link or a platform's token: a link is a
 * working key, and the token is write-only.
 */

/** Every platform FCP can donate to. A new one also needs its adapter (convex/lib/configDonations/registry.ts). */
export const DONATION_PLATFORM_IDS = ['mahsaserver'] as const;
export const DonationPlatformId = z.enum(DONATION_PLATFORM_IDS);
export type DonationPlatformId = z.infer<typeof DonationPlatformId>;

export const DONATION_LABELS: Record<DonationPlatformId, string> = { mahsaserver: 'MahsaServer' };

/** Bounds of what an admin may ask for. */
export const DONATION_MAX_TARGET = 200;
export const DONATION_MAX_DAILY = 50;
export const DONATION_MAX_NODES = 50;
export const DONATION_MAX_ADS_URL = 100;

/** Why a platform takes nothing new right now. */
export const DONATION_PAUSE_CODES = ['auth', 'quota'] as const;
export const DonationPauseCode = z.enum(DONATION_PAUSE_CODES);
export type DonationPauseCode = z.infer<typeof DonationPauseCode>;

/** Why a node cannot take a donated config. */
export const DONATION_NODE_REASONS = [
  'not_ready',
  'not_live',
  'server_off',
  'mode_unsupported',
  'no_group',
  'tier_not_allowed',
  'needs_edge',
] as const;
export const DonationNodeReason = z.enum(DONATION_NODE_REASONS);
export type DonationNodeReason = z.infer<typeof DonationNodeReason>;

/** What is wrong with one donated config, or why it was withdrawn. */
export const DONATION_PROBLEMS = [
  'issue_refused',
  'issue_unknown',
  'render_failed',
  'node_closed',
  'out_of_traffic',
  'platform_unreachable',
  'platform_refused',
  'platform_auth',
  'platform_quota',
  'backend_unreachable',
  'remote_left',
] as const;
export const DonationProblem = z.enum(DONATION_PROBLEMS);
export type DonationProblem = z.infer<typeof DonationProblem>;

export const DONATION_WITHDRAW_REASONS = [
  'admin',
  'lowered',
  'dropped',
  'refused',
  'node_removed',
  'node_retired',
] as const;
export const DonationWithdrawReason = z.enum(DONATION_WITHDRAW_REASONS);
export type DonationWithdrawReason = z.infer<typeof DonationWithdrawReason>;

export const DONATED_CONFIG_STATES = [
  'issuing',
  'submitting',
  'live',
  'withdrawing',
  'done',
  'failed',
] as const;
export const DonatedConfigState = z.enum(DONATED_CONFIG_STATES);
export type DonatedConfigState = z.infer<typeof DonatedConfigState>;

export const DonationPlatformView = z.object({
  id: DonationPlatformId,
  label: z.string(),
  enabled: z.boolean(),
  tokenSet: z.boolean(),
  adsUrl: z.string(),
  tierId: z.string().nullable(),
  /** The nodes donated configs may run on (node ids, see DonationNodeOption). */
  nodeIds: z.array(z.string()),
  target: z.number().int().nonnegative(),
  dailyLimit: z.number().int().nonnegative(),
  donatedToday: z.number().int().nonnegative(),
  pause: z.object({ code: DonationPauseCode, until: z.string().nullable() }).nullable(),
  /** Allowed nodes FCP stopped using after several configs in a row failed there. */
  heldNodeIds: z.array(z.string()),
  lastRunAt: z.string().nullable(),
  lastHealthAt: z.string().nullable(),
});
export type DonationPlatformView = z.infer<typeof DonationPlatformView>;

export const DonationNodeOption = z.object({
  id: z.string(),
  name: z.string(),
  server: z.string(),
  mode: z.string(),
  /** Null = a donated config can run here. `tier_not_allowed` is judged per tier: see `tierIds`. */
  reason: DonationNodeReason.nullable(),
  /** The tiers its location takes; null = every tier, so members use it too. */
  tierIds: z.array(z.string()).nullable(),
  /** The node's own address goes into the link (no edge stands in front of it). */
  exposesNode: z.boolean(),
});
export type DonationNodeOption = z.infer<typeof DonationNodeOption>;

export const DonatedConfigView = z.object({
  id: z.string(),
  platform: DonationPlatformId,
  name: z.string(),
  node: z.string(),
  state: DonatedConfigState,
  problem: DonationProblem.nullable(),
  withdrawReason: DonationWithdrawReason.nullable(),
  /** The platform's own verdict; null = not read yet. */
  active: z.boolean().nullable(),
  tested: z.boolean(),
  healthPercent: z.number().nullable(),
  /** How many times the platform handed it to someone. */
  deliveries: z.number().nullable(),
  usedBytes: z.number().nullable(),
  /** Null = no traffic cap. */
  limitBytes: z.number().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type DonatedConfigView = z.infer<typeof DonatedConfigView>;

/** GET /api/v1/admin/config-donations. */
export const ConfigDonationsResponse = z.object({
  platforms: z.array(DonationPlatformView),
  nodes: z.array(DonationNodeOption),
  configs: z.array(DonatedConfigView),
});
export type ConfigDonationsResponse = z.infer<typeof ConfigDonationsResponse>;

/** PATCH /api/v1/admin/config-donations/{platform}. An absent field keeps its value; a blank token too. */
export const DonationSettingsPatch = z.object({
  enabled: z.boolean().optional(),
  token: z.string().max(512).optional(),
  adsUrl: z.string().max(200).optional(),
  tierId: z.string().optional(),
  nodeIds: z.array(z.string()).max(DONATION_MAX_NODES).optional(),
  target: z.number().int().min(0).max(DONATION_MAX_TARGET).optional(),
  dailyLimit: z.number().int().min(1).max(DONATION_MAX_DAILY).optional(),
});
export type DonationSettingsPatch = z.infer<typeof DonationSettingsPatch>;

/** POST /api/v1/admin/config-donations/test-connection. */
export const DonationTestResult = z.union([
  z.object({
    ok: z.literal(true),
    total: z.number().int().nonnegative(),
    active: z.number().int().nonnegative(),
  }),
  z.object({ ok: z.literal(false), code: z.string() }),
]);
export type DonationTestResult = z.infer<typeof DonationTestResult>;

/** POST .../check-now and .../withdraw. */
export const DonationActionResult = z.object({ ok: z.literal(true) });
