/**
 * The one share link of a donated config (pure). A platform keeps a link as it
 * is and never fetches it again, so whatever leaves here is what its users run.
 */
import { DONATION_MAX_ADS_URL } from '../../../src/shared/contracts/configDonations';
import { decodeLinkList } from '../edges/render/links';

/**
 * The first link of a body the platform takes, under the donated config's own
 * name. Null when the body has none: an app that does not know VLESS
 * Encryption cannot use an encrypted entry, and FCP cannot tell which app
 * will read it.
 */
export function donatedLink(
  body: string,
  schemes: readonly string[],
  alias: string,
): string | null {
  for (const line of decodeLinkList(body)?.lines ?? []) {
    const scheme = /^([a-z0-9+.-]+):\/\//i.exec(line)?.[1]?.toLowerCase();
    if (!scheme || !schemes.includes(scheme)) continue;
    // A vmess link is one base64 blob with its name inside; none of FCP's modes make one.
    if (scheme === 'vmess') continue;
    const hash = line.indexOf('#');
    const bare = hash < 0 ? line : line.slice(0, hash);
    const encryption = /[?&]encryption=([^&]*)/i.exec(bare)?.[1];
    if (encryption && encryption.toLowerCase() !== 'none') continue;
    return `${bare}#${encodeURIComponent(alias)}`;
  }
  return null;
}

/**
 * The donor's channel or site as platforms want it: no scheme, and no `@`, so
 * a share link pasted by mistake is never published as the advert. Null when
 * it is not one.
 */
export function cleanAdsUrl(raw: string): string | null {
  const s = raw.trim().replace(/^https?:\/\//i, '');
  if (!s || s.length > DONATION_MAX_ADS_URL) return null;
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/[^\s@]*)?$/i.test(s) && !s.includes('://') ? s : null;
}
