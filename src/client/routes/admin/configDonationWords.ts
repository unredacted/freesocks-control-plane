/** What the Config donations page says (admin console: English only). */
import type {
  DonatedConfigView,
  DonationNodeOption,
  DonationNodeReason,
  DonationPlatformView,
  DonationProblem,
  DonationWithdrawReason,
} from '../../../shared/contracts/configDonations';
import type { z } from 'zod';
import type { TierAdmin } from '../../../shared/contracts/admin';
import { formatDateTime } from '../../lib/i18n/format';

type Tier = z.infer<typeof TierAdmin>;
export type Tone = 'good' | 'wait' | 'bad' | 'quiet';

const NODE_REASONS: Record<DonationNodeReason, string> = {
  not_ready: 'Not set up yet',
  not_live: 'Not live right now',
  server_off: 'Its backend is switched off',
  mode_unsupported: 'Hysteria nodes cannot be donated from yet',
  no_group: 'Its mode has no group on the backend',
  tier_not_allowed: 'Its location does not take the tier you picked',
  needs_edge: 'Needs a working edge in front of it first',
};

/** Why a node cannot be picked for this tier, or null. */
export function nodeBlocked(n: DonationNodeOption, tierId: string): string | null {
  if (n.reason) return NODE_REASONS[n.reason];
  if (tierId && n.tierIds && !n.tierIds.includes(tierId)) return NODE_REASONS.tier_not_allowed;
  return null;
}

/** What picking this node means for everyone else. */
export function nodeWarnings(n: DonationNodeOption, tierId: string): string[] {
  const out: string[] = [];
  if (n.exposesNode) out.push('Its own address becomes public');
  if (!n.tierIds || n.tierIds.some((t) => t !== tierId)) out.push('Also serves members');
  return out;
}

const PERIOD: Record<Tier['trafficStrategy'], string> = {
  MONTH: 'a month',
  WEEK: 'a week',
  DAY: 'a day',
  NO_RESET: 'in total',
};

export function capNote(tier: Tier | undefined): string | null {
  if (!tier) return null;
  if (tier.monthlyTrafficGb <= 0) return 'No traffic cap. No order or payment is recorded.';
  const resets = tier.trafficStrategy !== 'NO_RESET';
  return `Capped at ${tier.monthlyTrafficGb} GB ${PERIOD[tier.trafficStrategy]} for each config. Many people share one config, so this can run out fast; it then ${resets ? 'stops until the cap resets' : 'is replaced by a new one'}.`;
}

const REASONS: Record<DonationWithdrawReason, string> = {
  admin: 'You withdrew it',
  lowered: 'You lowered the number to keep live',
  dropped: 'The platform dropped it',
  refused: 'The platform refused it',
  node_removed: 'Its node was taken off the list',
  node_retired: 'Its node was retired',
};

const PROBLEMS: Record<DonationProblem, string> = {
  issue_refused: 'The backend refused to make the key.',
  issue_unknown: 'The backend did not say whether it made the key. FCP is checking.',
  render_failed: 'FCP could not build a link for it. The platform keeps the last one that worked.',
  node_closed: 'Its node is closed or has no working edge. The platform keeps the last link.',
  out_of_traffic: 'Its traffic cap is used up.',
  platform_unreachable: 'The platform did not answer. FCP tries again.',
  platform_refused: 'The platform refused the change.',
  platform_auth: 'The platform refused the API token.',
  platform_quota: 'The platform takes no more from you for now.',
  backend_unreachable: 'The backend did not answer. FCP tries again.',
  remote_left:
    'The key is deleted, but the platform never confirmed removing its entry. Remove it on their site.',
};

export function configStatus(c: DonatedConfigView): { label: string; tone: Tone; detail: string } {
  const why = c.problem ? PROBLEMS[c.problem] : '';
  switch (c.state) {
    case 'issuing':
      return { label: 'Being made', tone: why ? 'bad' : 'wait', detail: why };
    case 'submitting':
      return { label: 'Being sent', tone: why ? 'bad' : 'wait', detail: why };
    case 'withdrawing':
      return { label: 'Being withdrawn', tone: why ? 'bad' : 'wait', detail: why };
    case 'failed':
      return { label: 'Not made', tone: 'bad', detail: why };
    case 'done':
      return {
        label: 'Withdrawn',
        tone: c.problem ? 'bad' : 'quiet',
        detail: [c.withdrawReason ? `${REASONS[c.withdrawReason]}.` : '', why].join(' ').trim(),
      };
    case 'live':
      if (c.problem === 'out_of_traffic')
        return { label: 'Out of traffic', tone: 'bad', detail: why };
      if (c.active === null)
        return { label: 'Sent', tone: 'wait', detail: why || 'Not checked on the platform yet.' };
      if (!c.active)
        return {
          label: 'Not handed out',
          tone: 'bad',
          detail: why || 'It is out of the platform’s pool. FCP replaces it if it stays out.',
        };
      if (!c.tested)
        return {
          label: 'Sent',
          tone: 'wait',
          detail: why || 'Waiting for the platform’s own test.',
        };
      return { label: 'Live', tone: why ? 'bad' : 'good', detail: why };
  }
}

/** What needs the admin on this platform, most urgent first. */
export function platformNotices(
  p: DonationPlatformView,
  nodes: readonly DonationNodeOption[],
  tier: Tier | undefined,
): string[] {
  const out: string[] = [];
  if (p.pause?.code === 'auth')
    out.push(
      `${p.label} refused the API token. Nothing is donated or updated until you save a new one.`,
    );
  if (p.pause?.code === 'quota')
    out.push(
      `${p.label} takes no more from you for now. FCP tries again${p.pause.until ? ` after ${formatDateTime(p.pause.until)}` : ' later'}. Configs already there are kept up to date.`,
    );
  if (p.enabled && tier && !tier.isActive)
    out.push(`The tier "${tier.name}" is switched off, so no new configs are made.`);
  if (p.heldNodeIds.length > 0) {
    const names = p.heldNodeIds.map((id) => nodes.find((n) => n.id === id)?.name ?? 'a node');
    out.push(
      `Several configs in a row failed on ${names.join(', ')}. Check that ${names.length === 1 ? 'it' : 'they'} can be reached from Germany, where ${p.label} tests, then press Check now.`,
    );
  }
  return out;
}

export const TEST_WORDS: Record<string, string> = {
  no_token: 'Enter an API token first.',
  auth: 'The platform refused this token.',
  rate_limited: 'The platform asked to slow down. Try again in a minute.',
  unreachable: 'The platform did not answer. Try again later.',
};
