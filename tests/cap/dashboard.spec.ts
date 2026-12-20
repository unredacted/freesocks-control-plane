import { test, expect } from '../compat/browser/fixtures';

// The dashboard is reached on Cap's loopback port (ssh -L 3000 in production),
// never on the member origin.
test('v4 dashboard signs in and loads its assets/API on the admin port', async ({ page }) => {
  test.skip(process.env.FCP_CAP_TEST_V4 !== '1', 'v4 dashboard migration check');
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('response', (response) => {
    if (response.status() >= 400 && /\.(js|css|woff2)(\?|$)/.test(response.url())) {
      errors.push(`asset HTTP ${response.status()}`);
    }
  });
  const admin = process.env.FCP_CAP_ADMIN_URL!;
  await page.goto(`${admin}/`);
  await expect(page).toHaveURL(`${admin}/`);
  await page.getByLabel('Admin key', { exact: true }).fill(process.env.CAP_TEST_ADMIN_KEY!);
  const keysResponse = page.waitForResponse(
    (response) => response.url() === `${admin}/server/keys` && response.status() === 200,
  );
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const keys = (await (await keysResponse).json()) as { name: string }[];
  expect(keys.some((key) => key.name === 'integration-hashwx')).toBe(true);
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible({
    timeout: 15000,
  });
  expect(errors).toEqual([]);
});
