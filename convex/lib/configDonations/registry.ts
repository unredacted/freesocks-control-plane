/** Every donation platform's adapter, by the id in src/shared/contracts/configDonations.ts. */
import type { DonationPlatformId } from '../../../src/shared/contracts/configDonations';
import { mahsaserver } from './mahsaserver';
import type { DonationAdapter } from './types';

export const DONATION_ADAPTERS: Record<DonationPlatformId, DonationAdapter> = { mahsaserver };
