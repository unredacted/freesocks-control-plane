/**
 * Map an API error to a localized, user-facing message (P1-9). Consumers use
 * this in their onError handlers instead of reading `err.payload.error.message`
 * raw - so a 429 reads "too many attempts", a network failure reads "offline",
 * and a backend outage / parse failure reads a friendly localized string rather
 * than an opaque code or a TypeError.
 *
 * ERROR-SURFACE CONVENTION (pass 2): one surface per failure, never both.
 *  - Query/load errors and form-blocking errors render INLINE, next to the
 *    thing the user is looking at (and its Retry affordance).
 *  - Background mutation outcomes (the user may have scrolled/moved on) use a
 *    TOAST.
 * GetAccount's create flows are inline; Account's actions are toasts.
 */
import type { ZodError } from 'zod';
import { ApiCallError } from './api';
import { getLocale, t } from './i18n/index.svelte';

/**
 * First human-readable issue out of a ZodError - for client-side form
 * validation (safeParse BEFORE mutate). Never surface a raw ZodError string
 * (a multi-line path dump) in a toast.
 */
export function firstIssueMessage(err: ZodError): string {
  const issue = err.issues[0];
  if (!issue) return 'Invalid input';
  const path = issue.path.join('.');
  return path ? `${path}: ${issue.message}` : issue.message;
}

/**
 * Business-logic codes → catalog keys. Server error messages are English; a
 * member in fa/ar/ru/zh must get a translated string, so a code that is not
 * here shows them the general message (only English and the English-only admin
 * console show the server's own words). Add here when introducing a
 * member-facing error code.
 */
const CODE_MESSAGES: Record<string, () => string> = {
  'auth.unauthenticated': () => t('error.sessionExpired'),
  'auth.invalid_account_id': () => t('error.invalidAccountId'),
  'code.invalid': () => t('error.codeInvalid'),
  'account.delete_paid_membership': () => t('error.accountDeletePaid'),
  'issuance.in_progress': () => t('error.changeInProgress'),
  'backend.disabled': () => t('error.backendDisabled'),
  'backend.choice_disabled': () => t('error.backendDisabled'),
  'tier.no_peer': () => t('error.noPeerTier'),
  'devices.not_found': () => t('error.deviceNotFound'),
  'devices.unsupported': () => t('error.deviceUnsupported'),
  'devices.no_subscription': () => t('error.generic'),
  'devices.unavailable': () => t('error.backendUnavailable'),
  'hpke.sealed_required': () => t('error.serverError'),
  'server.error': () => t('error.serverError'),
  'billing.error': () => t('error.billing'),
  // Direct crypto checkout: the picked coin can't take this amount / isn't offered.
  'billing.coin_minimum': () => t('error.coinMinimum'),
  'billing.invalid_coin': () => t('error.coinUnavailable'),
  'content.unavailable': () => t('error.backendUnavailable'),
  // The raw-config view under edge-required delivery (the same refusals as the subscription).
  'delivery.unavailable': () => t('error.configUnavailable'),
  'mode.unavailable': () => t('error.modeUnavailable'),
  'server.no_alternative': () => t('error.noOtherServer'),
  'location.members_only': () => t('error.locationMembersOnly'),
  'location.switch_requires_membership': () => t('error.locationSwitchMembership'),
  'location.unavailable': () => t('error.locationUnavailable'),
  'location.same': () => t('error.locationSame'),
  'server.no_subscription': () => t('error.generic'),
  'server.unsupported': () => t('error.switchServerUnsupported'),
  'backend.placement_unresolved': () => t('error.backendUnavailable'),
  'auth.ip_unresolved': () => t('error.networkUnknown'),
  'billing.ip_unresolved': () => t('error.networkUnknown'),
  'freetier.ip_unresolved': () => t('error.networkUnknown'),
  'freetier.cap_reached': () => t('error.freeCapReached'),
  'rate_limit.country_day': () => t('error.countryDayLimit'),
  'auth.reauthentication_required': () => t('error.signInAgain'),
  'session.pop_bind_invalid': () => t('error.sessionExpired'),
  'account.exists': () => t('error.alreadySignedIn'),
  'hpke.key_unavailable': () => t('error.serverError'),
  'billing.disabled': () => t('error.billing'),
  'billing.unavailable': () => t('error.billing'),
  'billing.not_configured': () => t('error.billing'),
  'billing.duration_unavailable': () => t('error.billing'),
  'mode.fallback_unbound': () => t('error.modeUnavailable'),
  'exit.none': () => t('error.noBetterLocation'),
  config: () => t('error.captchaUnconfigured'),
  not_found: () => t('error.generic'),
};

/** Whether the page is in English: the member site in English, or the admin console. */
function showsServerWords(): boolean {
  if (getLocale() === 'en') return true;
  return typeof window !== 'undefined' && window.location.pathname.startsWith('/admin');
}

export function apiErrorMessage(err: unknown): string {
  if (err instanceof ApiCallError) {
    if (err.status === 0) return t('error.offline');
    const code = err.payload.error.code;
    // A daily limit says so: "wait a minute" would be wrong for it.
    if (err.status === 429) return (CODE_MESSAGES[code] ?? (() => t('error.rateLimited')))();
    if (code === 'backend.unavailable') return t('error.backendUnavailable');
    if (code.startsWith('auth.captcha')) return t('error.captchaFailed');
    if (
      code === 'client.parse_error' ||
      code === 'issuance.failed' ||
      code === 'account.create_failed'
    )
      return t('error.generic');
    const mapped = CODE_MESSAGES[code];
    if (mapped) return mapped();
    // `http.<status>` means the body carried no structured envelope at all
    // (e.g. a reverse-proxy 502 page) - never worth echoing.
    if (code.startsWith('http.')) {
      return err.status >= 500 ? t('error.serverError') : t('error.generic');
    }
    // An unmapped, specific server message (e.g. a validation detail) is English:
    // show it only where the page is English too.
    return (showsServerWords() && err.payload.error.message) || t('error.generic');
  }
  return t('error.generic');
}
