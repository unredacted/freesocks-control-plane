import type { OriginStatus } from '@shared/contracts/edges';

/** The server decides delivery. Inventory can suggest a remedy, never prove delivery. */
export interface WaysDelivery {
  headline: string;
  detail: string;
  inventory?: string;
  tone?: 'danger' | 'warning';
  action?: 'render' | 'enable' | 'bindings' | 'apps' | 'plan' | 'retry' | 'transports' | 'pool';
  reviewRenderingNext?: boolean;
}

export function waysDelivery(input: {
  fronting: boolean;
  manual: boolean;
  status: OriginStatus | null;
  direct: boolean;
  staged: boolean;
  published: number | null;
  rendering: boolean | undefined;
}): WaysDelivery {
  const { fronting, manual, status, direct, staged, published, rendering } = input;
  if (!fronting) {
    if (!direct)
      return {
        headline: 'Set up a transport first',
        detail:
          'No transport uses the direct address yet. Check the profile and addresses in Transports.',
        action: 'transports',
      };
    return staged
      ? { headline: 'Direct address ready', detail: 'Members can use it once the node goes live.' }
      : {
          headline: 'Members connect directly',
          detail: 'The node’s own address is configured for these transports.',
        };
  }
  const delivery = status?.delivery;
  if (manual || delivery?.kind === 'manual')
    return {
      headline: 'You distribute the client settings',
      detail:
        'Use the connection plan to set up clients by hand. Send updated settings whenever an address changes.',
      inventory: 'Publishing an address here does not update clients.',
      action: 'plan',
    };
  const unknown: WaysDelivery = {
    tone: 'warning',
    headline: 'Member delivery unknown',
    detail:
      'We couldn’t confirm what members receive. Check delivery again before changing addresses.',
    inventory: 'Publication alone does not confirm delivery.',
    action: 'retry',
  };
  if (!delivery) return unknown;
  switch (delivery.kind) {
    case 'direct':
      return {
        headline: status?.fronted ? 'Waiting for go-live' : 'Members still use the direct address',
        detail: status?.fronted
          ? 'This node has no direct fallback. Members get its addresses only after go-live.'
          : 'Subscriptions switch to provider addresses after testing and go-live.',
        inventory: 'Subscriptions do not include these addresses yet.',
      };
    case 'serving':
      if (published === 0) return unknown;
      return {
        headline: 'Subscriptions include provider addresses',
        detail: direct
          ? 'This node also serves transports on its direct address.'
          : 'Members get an eligible address when their subscription refreshes.',
        inventory: 'The addresses a member receives depend on their transport and location.',
      };
    case 'degraded':
      return {
        tone: 'warning',
        headline: 'Some configurations may be unavailable',
        detail:
          'A sample subscription failed to render. Review what apps receive before changing addresses.',
        inventory: 'Some clients may be unable to download these addresses.',
        action: 'apps',
      };
    case 'dark': {
      const outage: WaysDelivery = {
        tone: 'danger',
        headline: 'New configurations unavailable',
        detail: 'Existing clients keep their last configuration.',
        inventory: 'Members can’t download these addresses right now.',
      };
      if (delivery.code === 'empty_pool') {
        if (published !== null && published > 0) return unknown;
        return {
          ...outage,
          detail: 'No address is published. ' + outage.detail,
          action: 'pool',
          reviewRenderingNext: rendering === false,
        };
      }
      if (delivery.code === 'render_disabled')
        return {
          ...outage,
          detail: 'Subscription rendering is off. ' + outage.detail,
          action: 'render',
        };
      if (delivery.code === 'relay_disabled')
        return {
          ...outage,
          detail: 'Fronting is disabled on this node. ' + outage.detail,
          action: 'enable',
        };
      if (delivery.code === 'relay_missing')
        return {
          ...outage,
          detail: 'Delivery still points to a missing node. ' + outage.detail,
          action: 'bindings',
        };
      return { ...outage, action: 'apps' };
    }
  }
}
