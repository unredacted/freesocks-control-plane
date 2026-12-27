/**
 * Client side of deleting an account (POST /api/v1/account/delete).
 */
import { clearSessionKey } from './pop';
import { clearConnectionModePref } from './connectionModePref.svelte';
import { clearStoredReferralCode } from './referral';
import { clearReturnAsked } from './returnQuestion';

/** sessionStorage flag: the next page load says the account was deleted, once. */
export const ACCOUNT_DELETED_FLAG = 'fs_account_deleted';

/**
 * After a deletion: forget everything this browser kept for the account (the
 * PoP session key, the chosen connection mode, a stored referral code, the day
 * the returning-member question was shown, the one-time membership flag) and leave a one-time flag for the home page's
 * notice. The device's own settings (language, theme) stay.
 */
export async function clearMemberStateAfterDeletion(): Promise<void> {
  await clearSessionKey('member').catch(() => {});
  clearConnectionModePref();
  clearStoredReferralCode();
  clearReturnAsked();
  try {
    sessionStorage.removeItem('fs_lapsed_downgrade');
    sessionStorage.setItem(ACCOUNT_DELETED_FLAG, '1');
  } catch {
    /* storage disabled - nothing else was kept there either */
  }
}

/** Read and clear the one-time "account deleted" flag. */
export function takeAccountDeletedFlag(): boolean {
  try {
    if (sessionStorage.getItem(ACCOUNT_DELETED_FLAG) !== '1') return false;
    sessionStorage.removeItem(ACCOUNT_DELETED_FLAG);
    return true;
  } catch {
    return false;
  }
}
