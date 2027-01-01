// @vitest-environment node
/**
 * A page shown in another language has no English on it: every message is
 * translated in every language, and is translated again when its English changes
 * (`scripts/i18n-lock.ts`).
 */
import { describe, expect, test } from 'vitest';
import {
  outdated,
  readCatalog,
  readLock,
  stamp,
  TRANSLATED_LOCALES,
  type Catalog,
} from '../../../../scripts/i18n-lock';

const en = readCatalog('en');
const SCRIPT = { fa: /\p{sc=Arab}/u, ar: /\p{sc=Arab}/u, ru: /\p{sc=Cyrl}/u, zh: /\p{sc=Han}/u };

/** Messages that are only a name, so they read the same in every language. */
const ONLY_A_NAME = new Set([
  'reveal.downloadFilename',
  'account.redeemPlaceholder',
  'referral.fieldPlaceholder',
  'hpke.badgeOff',
  'hero.qrShow',
  'get.backendMultiProtocol',
  'upgrade.payBtcpay',
  'upgrade.payPaypal',
  'setup.android',
  'setup.ios',
  'setup.windows',
  'setup.desktop',
  'setup.linkKind.play',
  'setup.linkKind.appStore',
  'delivery.freedomWsTitle',
  'delivery.freedomRealityTitle',
  'delivery.freedomXhttpTitle',
  'delivery.privacyRealityTitle',
  'delivery.privacyHysteriaTitle',
  'home.impact.bonusGb',
  'direct.lightning',
  'bot.starsAmount',
]);

/**
 * Latin-letter words a translation may hold: names of apps, protocols, coins
 * and companies, and what an app or an exchange shows in English itself.
 */
const NAMES = new Set(
  `API ASN Android App Apple Bitcoin Bluesky CDN Clash DNS DNSSEC DSA Encrypted Face ID Wi Fi FlClash FreeSocks FSM FSR XXXX
  GB GitHub Google HPKE HTTPS HWID Hiddify Hysteria IP Karing Lightning Linux Mac Mastodon Memo Tag Destination Meta for Mihomo mihomo
  Monero ML Outline PIN Party PayPal Play QR REALITY Shadowsocks Stars Stash Store TLS TUN TV Telegram Throne Tor Touch Tron UDP URL
  USDT Unredacted VLESS VPN Verge Rev Web WebSocket Windows Wing Workers XHTTP Xray Zcash dnscrypt proxy encryption none iCloud iOS iPad
  iPhone macOS sing box Ctrl Enter`.split(/\s+/),
);

/**
 * Messages that quote another app's or the phone's own buttons. Where that app
 * has no Persian or Arabic, the button is in English and is quoted that way.
 */
const QUOTES_A_BUTTON =
  /^setup\.(fixSteps|autoUpdate)\.|^setup\.pick\.pasteHint|^setup\.store\.howSignIn$/;

/** The words a reader sees: a plural message's variants, without its selectors. */
function shown(text: string): string[] {
  if (!text.startsWith('[{')) return [text];
  return (JSON.parse(text) as { match: Record<string, string> }[]).flatMap((m) =>
    Object.values(m.match),
  );
}
const placeholders = (text: string) => [...new Set(text.match(/\{\w+\}/g) ?? [])].sort();
/** Latin words that aren't names: placeholders, bot commands, handles and addresses set aside. */
const englishWords = (text: string) =>
  (
    text
      .replace(/Apple Account|\{\w+\}|[/@]\w+|\w+(\.\w+)+|\b\w*\d\w*\b/g, ' ')
      .match(/[A-Za-z][A-Za-z'’]+/g) ?? []
  ).filter((w) => !NAMES.has(w));

describe.each(TRANSLATED_LOCALES)('%s', (locale) => {
  const own = readCatalog(locale);
  const each = (bad: (text: string, key: string) => unknown) =>
    Object.keys(en).filter((k) => own[k] !== undefined && bad(own[k]!, k));

  test('has every message and no other', () => {
    expect(
      Object.keys(en).filter((k) => !own[k]?.trim()),
      `translate these in messages/${locale}.json`,
    ).toEqual([]);
    expect(Object.keys(own).filter((k) => !(k in en))).toEqual([]);
  });

  test('is written in its own script, with no English words left in', () => {
    expect(
      each((text, k) => !ONLY_A_NAME.has(k) && shown(text).some((s) => !SCRIPT[locale].test(s))),
    ).toEqual([]);
    const left = Object.keys(own)
      .filter((k) => !ONLY_A_NAME.has(k) && !QUOTES_A_BUTTON.test(k))
      .flatMap((k) => shown(own[k]!).flatMap((s) => englishWords(s).map((w) => `${k}: ${w}`)));
    expect(left, 'translate these words, or add a name to NAMES').toEqual([]);
  });

  test('fills in the same values as the English', () => {
    expect(
      each((text, k) => {
        const wanted = placeholders(shown(en[k]!).join(' '));
        return placeholders(shown(text).join(' ')).join() !== wanted.join();
      }),
    ).toEqual([]);
  });

  test('has no em-dash or en-dash', () => {
    expect(each((text) => /[—–]/.test(text))).toEqual([]);
  });
});

test('no English text changed after it was translated', () => {
  expect(
    outdated(en, readLock()),
    'update these in fa, ar, ru and zh, then run `bun run i18n:stamp`',
  ).toEqual([]);
  expect(Object.keys(readLock()).filter((k) => !(k in en))).toEqual([]);
});

describe('stamping', () => {
  const all = (c: Catalog) => Object.fromEntries(TRANSLATED_LOCALES.map((l) => [l, c]));
  const first = stamp({ a: 'Hi' }, all({ a: 'x' }), {});
  const lock = 'lock' in first ? first.lock : {};

  test('a missing translation is refused', () => {
    expect(stamp({ a: 'Hi', b: 'Bye' }, all({ a: 'x' }), lock)).toEqual({
      refused: ['b (fa, ar, ru, zh)'],
    });
  });

  test('changed English is refused until every language changes too', () => {
    expect(outdated({ a: 'Hello' }, lock)).toEqual(['a']);
    expect(stamp({ a: 'Hello' }, { ...all({ a: 'y' }), zh: { a: 'x' } }, lock)).toEqual({
      refused: ['a (zh)'],
    });
    const next = stamp({ a: 'Hello' }, all({ a: 'y' }), lock);
    expect('lock' in next && outdated({ a: 'Hello' }, next.lock)).toEqual([]);
  });

  test('a change that kept the meaning can be stamped by name', () => {
    expect(stamp({ a: 'Hi.' }, all({ a: 'x' }), lock, new Set(['a']))).toHaveProperty('lock');
  });
});
