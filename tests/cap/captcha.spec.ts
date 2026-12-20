import { test, expect } from '../compat/browser/fixtures';
import { verifyCaptcha } from '../../convex/lib/captcha';
import { execFileSync } from 'node:child_process';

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
// be posted.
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
// The signal results (`sg`) in a redeem body. The script's output travels as a
// JSON string inside the JSON body.
function postedSignals(value: unknown): Record<string, unknown> | null {
  if (typeof value === 'string' && value.startsWith('{')) {
    try {
      return postedSignals(JSON.parse(value));
    } catch {
      return null;
    }
  }
  if (!value || typeof value !== 'object') return null;
  for (const [name, inner] of Object.entries(value)) {
    if (name === 'sg' && inner && typeof inner === 'object')
      return inner as Record<string, unknown>;
    const found = postedSignals(inner);
    if (found) return found;
  }
  return null;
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
    const redeems: string[] = [];
    page.on('request', (request) => {
      if (request.method() === 'POST' && new URL(request.url()).pathname.endsWith('/redeem'))
        redeems.push(request.postData() ?? '');
    });
    const response = await page.goto(`/?siteKey=${key.siteKey}`);
    expect(response!.headers()['content-security-policy']).toContain("'nonce-");
    expect(response!.headers()['content-security-policy']).not.toContain('cdn.jsdelivr.net');
    await page.locator('cap-widget').getByRole('button').click();
    const token = page.getByTestId('token');
    await expect(token).not.toHaveText('', { timeout: 60_000 });
    const first = (await token.textContent())!;
    process.env.CAP_API_ENDPOINT = `${process.env.FCP_CAP_TEST_URL}/cap`;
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
      expect(redeems.length).toBeGreaterThan(0);
      for (const body of redeems) {
        const signals = postedSignals(JSON.parse(body));
        expect(Object.keys(signals ?? {})).toContain('automationMarkers');
        expect(Object.keys(signals!).filter((name) => DEVICE_TRAITS.includes(name))).toEqual([]);
      }
    }
    // Not isolated: Strict's behavior and interaction checks watch the page.
    expect(await page.evaluate(() => window.CAP_ISOLATE)).toBeUndefined();
    expect(await page.evaluate(() => window.CAP_DISABLE_WIDGET_REF)).toBe(true);
  });
}

test('instrumentation runs same-origin and error recovery stays on our origin', async ({
  page,
}) => {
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
  expect(permissions.every((value) => value === 'allow-scripts allow-same-origin')).toBe(true);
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
  process.env.CAP_API_ENDPOINT = `${process.env.FCP_CAP_TEST_URL}/cap`;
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

  // The widget reports instr_csp_blocked when the frame's script did not run
  // (or an isolated frame missed its one-second deadline). The component
  // remounts and solves without a click.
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

// The behavior trace (`bh`) inside a redeem body, found the way postedSignals
// finds `sg`.
function postedTrace(value: unknown): { k?: unknown[]; n?: number[] } | null {
  if (typeof value === 'string' && value.startsWith('{')) {
    try {
      return postedTrace(JSON.parse(value));
    } catch {
      return null;
    }
  }
  if (!value || typeof value !== 'object') return null;
  for (const [name, inner] of Object.entries(value)) {
    if (name === 'bh' && inner && typeof inner === 'object') return inner as { k?: unknown[] };
    const found = postedTrace(inner);
    if (found) return found;
  }
  return null;
}

test('Strict: behavior and interaction blocking accept a person, and skip marked fields', async ({
  page,
}) => {
  test.skip(!process.env.FCP_CAP_TEST_STRICT_KEY, 'the Strict key exists only on the v4 image');
  const key = JSON.parse(process.env.FCP_CAP_TEST_STRICT_KEY!) as {
    siteKey: string;
    secretKey: string;
  };
  const redeems: string[] = [];
  page.on('request', (request) => {
    if (request.method() === 'POST' && new URL(request.url()).pathname.endsWith('/redeem'))
      redeems.push(request.postData() ?? '');
  });
  await page.goto(`/?siteKey=${key.siteKey}`);
  // Move, type and pause like a person before asking for the check.
  for (const [x, y] of [
    [120, 140],
    [380, 220],
    [260, 330],
    [440, 120],
  ] as const) {
    await page.mouse.move(x, y, { steps: 14 });
    await page.waitForTimeout(120);
  }
  await page.getByTestId('plain').click();
  await page.keyboard.type('hello', { delay: 140 });
  await page.getByTestId('secret').click();
  await page.keyboard.type('12345678', { delay: 140 });
  await page.waitForTimeout(400);
  await page.locator('cap-widget').getByRole('button').click();
  const token = page.getByTestId('token');
  await expect(token).not.toHaveText('', { timeout: 60_000 });
  process.env.CAP_API_ENDPOINT = `${process.env.FCP_CAP_TEST_URL}/cap`;
  process.env.CAP_SITE_KEY = key.siteKey;
  process.env.CAP_SECRET = key.secretKey;
  expect(await verifyCaptcha((await token.textContent())!)).toMatchObject({ success: true });
  // The frame saw the page: a trace was posted. Its key timings hold the five
  // keys typed in the plain field and none of the eight in the marked one.
  const traces = redeems.map((body) => postedTrace(JSON.parse(body))).filter(Boolean);
  expect(traces.length).toBeGreaterThan(0);
  expect(traces.at(-1)!.k).toHaveLength(5);
});
