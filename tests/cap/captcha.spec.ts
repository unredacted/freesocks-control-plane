import { test, expect } from '../compat/browser/fixtures';
import { verifyCaptcha } from '../../convex/lib/captcha';
import { execFileSync } from 'node:child_process';
import { inflateRawSync } from 'node:zlib';

const valkey = (...args: string[]) =>
  execFileSync(
    'docker',
    [
      'compose',
      '--env-file',
      '/dev/null',
      '-p',
      process.env.FCP_CAP_TEST_PROJECT!,
      '-f',
      'docker-compose.cap-test.yml',
      'exec',
      '-T',
      'valkey',
      'valkey-cli',
      ...args,
    ],
    { encoding: 'utf8' },
  ).trim();

const keys = JSON.parse(process.env.FCP_CAP_TEST_KEYS!) as Record<
  string,
  { siteKey: string; secretKey: string }
>;

// Cap 4.1.0+: the script the server gives a solving browser carries a table
// of browser signals and posts back what they return. docker/cap/patch.mjs
// keeps the ones that tell a browser from an automated one and drops these,
// the device traits the server would join into a device fingerprint. None may
// reach the browser.
const DEVICE_TRAITS = [
  'cssTrigonometry',
  'deviceMemory',
  'fontList',
  'hardwareConcurrency',
  'instanceOverrides',
  'intlLocale',
  'languages',
  'mathResults',
  'monochromeDepth',
  'nanSignByte',
  'oscpu',
  'pdfViewerEnabled',
  'platform',
  'radioFontFamily',
  'timezone',
  'touchSupport',
  'vendor',
  'vendorGlobals',
  'webgl2Limits',
  'webglRenderer',
];
// The signal collectors in a challenge response. Its instrumentation (the
// `instrumentation` string, or in a format-2 hashwx challenge the `blob` of
// the `instrumentation` protocol entry) is the base64 of a raw-deflated script
// that starts with the signal script (`var x=function(){...}`, unobfuscated)
// ahead of the obfuscated probe. Read from what the browser is sent: from Cap
// 4.1.2 the result it posts back is encrypted, so the posted signal names
// cannot be read off the redeem body.
function instrumentationBlob(value: unknown): string | null {
  if (!value || typeof value !== 'object') return null;
  const v = value as Record<string, unknown>;
  if (typeof v.instrumentation === 'string') return v.instrumentation;
  const payload = v.payload as Record<string, unknown> | undefined;
  if (v.protocol === 'instrumentation' && typeof payload?.blob === 'string') return payload.blob;
  for (const inner of Object.values(v)) {
    const found = instrumentationBlob(inner);
    if (found) return found;
  }
  return null;
}
function servedSignals(value: unknown): string[] | null {
  const blob = instrumentationBlob(value);
  if (!blob) return null;
  const script = inflateRawSync(Buffer.from(blob, 'base64')).toString('utf8');
  // The same table patch.mjs cuts down: the one `name: function` object
  // literal that lists mathRandom.
  const tables = [...script.matchAll(/[\w$]+=\{((?:[\w$]+:[\w$]+,?)+)\}/g)].filter((m) =>
    /(^|,)mathRandom:/.test(m[1]!),
  );
  if (tables.length !== 1) return null;
  return tables[0]![1]!.split(',').map((pair) => pair.split(':')[0]!);
}

for (const protocol of ['hashwx', 'sha256-pow']) {
  test(`${protocol}: real solve, single-use verification and retry under production CSP`, async ({
    page,
  }) => {
    const key = keys[protocol]!;
    if (protocol === 'sha256-pow') {
      await page.addInitScript(() => {
        Object.defineProperty(window, 'DecompressionStream', { value: undefined });
      });
    }
    const external: string[] = [];
    const cspErrors: string[] = [];
    await page.route('**/*', async (route) => {
      if (new URL(route.request().url()).origin !== process.env.FCP_CAP_TEST_URL) {
        external.push(route.request().url());
        await route.abort();
      } else await route.continue();
    });
    page.on('console', (message) => {
      if (/violates.*Content Security Policy|Refused to/i.test(message.text()))
        cspErrors.push(message.text());
    });
    const challenges: Promise<unknown>[] = [];
    page.on('response', (response) => {
      if (
        response.request().method() === 'POST' &&
        new URL(response.url()).pathname.endsWith('/challenge')
      )
        challenges.push(response.json().catch(() => null));
    });
    const response = await page.goto(`/?siteKey=${key.siteKey}`);
    expect(response!.headers()['content-security-policy']).toContain("'nonce-");
    expect(response!.headers()['content-security-policy']).not.toContain('cdn.jsdelivr.net');
    await page.locator('cap-widget').getByRole('button').click();
    const token = page.getByTestId('token');
    await expect(token).not.toHaveText('', { timeout: 60_000 });
    const first = (await token.textContent())!;
    if (process.env.FCP_CAP_TEST_V4 === '1') {
      // These keys cannot block automated browsers (Playwright's are), so a
      // check that would refuse real visitors shows only as a flag. Cap's own
      // cdc_ bait must not be taken for chromedriver (patch.mjs section 11).
      const { f: flags } = JSON.parse(valkey('GET', `token:${first}`)) as { f: string[] };
      expect(flags).toContain('isolated_frame');
      expect(flags).not.toContain('automation_globals');
    }
    process.env.CAP_API_ENDPOINT = process.env.FCP_CAP_ADMIN_URL;
    process.env.CAP_SITE_KEY = key.siteKey;
    process.env.CAP_SECRET = key.secretKey;
    expect(await verifyCaptcha(first)).toMatchObject({ success: true, configured: true });
    expect(await verifyCaptcha(first)).toMatchObject({ success: false, configured: true });

    // A failed login consumes its token. Exercise the component's real remount.
    await page.getByRole('button', { name: 'Retry submission' }).click();
    await expect(token).toHaveText('');
    await page.locator('cap-widget').getByRole('button').click();
    await expect(token).not.toHaveText('', { timeout: 60_000 });
    const second = (await token.textContent())!;
    expect(second).not.toBe(first);
    expect(Number(valkey('PTTL', `token:${second}`))).toBeGreaterThan(0);
    expect(valkey('PEXPIRE', `token:${second}`, '1')).toBe('1');
    await expect.poll(() => valkey('EXISTS', `token:${second}`)).toBe('0');
    expect(await verifyCaptcha(second)).toMatchObject({ success: false });
    await page.getByRole('button', { name: 'Retry submission' }).click();
    await page.locator('cap-widget').getByRole('button').click();
    await expect(token).not.toHaveText('', { timeout: 60_000 });
    expect(await verifyCaptcha((await token.textContent())!)).toMatchObject({ success: true });
    expect(external).toEqual([]);
    expect(cspErrors).toEqual([]);
    if (process.env.FCP_CAP_TEST_V4 === '1') {
      expect(challenges.length).toBeGreaterThan(0);
      for (const body of await Promise.all(challenges)) {
        const signals = servedSignals(body);
        expect(signals ?? []).toContain('automationMarkers');
        expect(signals!.filter((name) => DEVICE_TRAITS.includes(name))).toEqual([]);
      }
    }
    expect(await page.evaluate(() => window.CAP_ISOLATE)).toBe(true);
    expect(await page.evaluate(() => window.CAP_DISABLE_WIDGET_REF)).toBe(true);
  });
}

// Chromium runs the isolated frame in its own process, and the frame lays out
// no text until it has been told its size. Cap must not measure before that, or
// it takes an ordinary visitor for a client that draws nothing (patch.mjs
// section 12). How long it takes varies, so the frame is hidden for a moment
// here: it then has no layout when it loads, every time.
test('an isolated frame is measured only once it lays out text', async ({ page }) => {
  test.skip(process.env.FCP_CAP_TEST_V4 !== '1', 'the overlay exists only on the v4 image');
  await page.addInitScript(() => {
    if (window !== window.top) return;
    const append = Node.prototype.appendChild;
    Node.prototype.appendChild = function <T extends Node>(node: T): T {
      if (node instanceof HTMLIFrameElement) {
        node.style.display = 'none';
        setTimeout(() => (node.style.display = ''), 400);
      }
      return append.call(this, node) as T;
    };
  });
  await page.goto(`/?siteKey=${keys.hashwx!.siteKey}`);
  await page.locator('cap-widget').getByRole('button').click();
  const token = page.getByTestId('token');
  await expect(token).not.toHaveText('', { timeout: 60_000 });
  const { f: flags } = JSON.parse(valkey('GET', `token:${await token.textContent()}`)) as {
    f: string[];
  };
  expect(flags).toContain('isolated_frame');
  expect(flags).not.toContain('geometry_unmeasured');
});

test('instrumentation is isolated and error recovery stays on our origin', async ({ page }) => {
  const key = keys.hashwx!;
  await page.addInitScript(() => {
    // Capture the permissions at insertion, even if a fast solve removes the
    // frame before Playwright can locate it. This does not replace the solver.
    const permissions: (string | null)[] = [];
    Object.assign(window, { capFramePermissions: permissions });
    const append = Node.prototype.appendChild;
    Node.prototype.appendChild = function <T extends Node>(node: T): T {
      if (node instanceof HTMLIFrameElement) permissions.push(node.getAttribute('sandbox'));
      return append.call(this, node) as T;
    };
  });
  await page.goto(`/?siteKey=${key.siteKey}`);
  await page.locator('cap-widget').getByRole('button').click();
  await expect(page.getByTestId('token')).not.toHaveText('', { timeout: 60_000 });
  const permissions = await page.evaluate(
    () => (window as unknown as { capFramePermissions: string[] }).capFramePermissions,
  );
  expect(permissions.length).toBeGreaterThan(0);
  expect(permissions.every((value) => value === 'allow-scripts')).toBe(true);
  expect(await page.locator('cap-widget').getAttribute('data-cap-troubleshooting-url')).toBe(
    '/#faq',
  );
  await page.locator('cap-widget').evaluate((widget) => {
    HTMLElement.prototype.dispatchEvent.call(
      widget,
      new CustomEvent('error', { detail: { code: 'instr_timeout' } }),
    );
  });
  await expect(page.locator('cap-widget')).toHaveCount(0);
  await expect(page.getByTestId('token')).toHaveText('');
  await expect(page.locator('iframe')).toHaveCount(0);
  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  await expect(page.locator('cap-widget')).toHaveCount(1);
});

test('a slow instrumentation frame gets one silent retry, a second block shows the failure', async ({
  page,
}) => {
  const key = keys.hashwx!;
  process.env.CAP_API_ENDPOINT = process.env.FCP_CAP_ADMIN_URL;
  process.env.CAP_SITE_KEY = key.siteKey;
  process.env.CAP_SECRET = key.secretKey;
  const fail = () =>
    page.locator('cap-widget').evaluate((widget) => {
      HTMLElement.prototype.dispatchEvent.call(
        widget,
        new CustomEvent('error', { detail: { code: 'instr_csp_blocked' } }),
      );
    });
  await page.goto(`/?siteKey=${key.siteKey}`);
  await expect(page.locator('cap-widget')).toHaveCount(1);

  // The widget reports instr_csp_blocked when the isolated frame misses its
  // one-second deadline. The component remounts and solves without a click.
  await fail();
  await expect(page.getByText("Couldn't complete the human check")).toHaveCount(0);
  await expect(page.getByTestId('token')).not.toHaveText('', { timeout: 60_000 });
  expect(await verifyCaptcha((await page.getByTestId('token').textContent())!)).toMatchObject({
    success: true,
  });

  // A solve re-arms the retry; two blocks in a row are a real CSP problem.
  // Hold challenges open so the silent retry cannot finish in between.
  await page.route('**/challenge', () => {});
  await page.getByRole('button', { name: 'Retry submission' }).click();
  await expect(page.getByTestId('token')).toHaveText('');
  await fail();
  await expect(page.locator('cap-widget')).toHaveCount(1);
  await fail();
  await expect(page.locator('cap-widget')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Retry', exact: true })).toBeVisible();
});

test('Strict: an isolated frame still solves, the page-watching settings only report', async ({
  page,
}) => {
  test.skip(!process.env.FCP_CAP_TEST_STRICT_KEY, 'the Strict key exists only on the v4 image');
  const key = JSON.parse(process.env.FCP_CAP_TEST_STRICT_KEY!) as {
    siteKey: string;
    secretKey: string;
  };
  await page.goto(`/?siteKey=${key.siteKey}`);
  expect(await page.evaluate(() => window.CAP_ISOLATE)).toBe(true);
  await page.locator('cap-widget').getByRole('button').click();
  const token = page.getByTestId('token');
  await expect(token).not.toHaveText('', { timeout: 60_000 });
  process.env.CAP_API_ENDPOINT = process.env.FCP_CAP_ADMIN_URL;
  process.env.CAP_SITE_KEY = key.siteKey;
  process.env.CAP_SECRET = key.secretKey;
  expect(await verifyCaptcha((await token.textContent())!)).toMatchObject({ success: true });
});
