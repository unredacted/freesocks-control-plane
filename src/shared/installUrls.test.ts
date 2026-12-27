import { describe, expect, test } from 'vitest';
import { installLinks } from './installUrls';

const homepageUrl = 'https://app.example/releases';
const installUrls = { android: 'https://play.example/app', ios: 'https://store.example/app' };

describe('installLinks', () => {
  test("a platform's own link comes first, the homepage second", () => {
    expect(installLinks({ homepageUrl, installUrls }, 'android')).toEqual({
      url: installUrls.android,
      other: homepageUrl,
    });
  });
  test('an iPhone is never sent to a page it cannot install from', () => {
    expect(installLinks({ homepageUrl, installUrls }, 'ios')).toEqual({
      url: installUrls.ios,
      other: null,
    });
  });
  test('without a link of its own, the homepage alone', () => {
    const only = { url: homepageUrl, other: null };
    expect(installLinks({ homepageUrl, installUrls }, 'windows')).toEqual(only);
    expect(installLinks({ homepageUrl }, 'android')).toEqual(only);
    expect(installLinks({ homepageUrl, installUrls: { android: homepageUrl } }, 'android')).toEqual(
      only,
    );
  });
});
