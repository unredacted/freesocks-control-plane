import { defineConfig } from '@playwright/test';
import compatibility from '../compat/playwright.config';

export default defineConfig({
  testDir: '.',
  testMatch: ['captcha.spec.ts', 'dashboard.spec.ts'],
  timeout: 90_000,
  workers: 1,
  forbidOnly: !!process.env.CI,
  use: {
    baseURL: process.env.FCP_CAP_TEST_URL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  // Cap's browser check lists speech-synthesis voices. Firefox on a Linux box
  // without speech-dispatcher (CI runners) answers with a "You can't use
  // speech synthesis" bar, once per browser session, which slides in above the
  // page. A press and release that straddle its arrival fire no click, so when
  // it lands mid-click (a slow runner makes that likely) the first Firefox
  // solve against Cap 4.x waits a minute for a token that never comes.
  // The pref only silences that bar; speechSynthesis and its voices are
  // unchanged, so Cap sees the same browser.
  projects: (compatibility.projects ?? []).map((project) =>
    project.use?.browserName === 'firefox'
      ? {
          ...project,
          use: {
            ...project.use,
            launchOptions: {
              ...project.use.launchOptions,
              firefoxUserPrefs: {
                ...project.use.launchOptions?.firefoxUserPrefs,
                'media.webspeech.synth.dont_notify_on_error': true,
              },
            },
          },
        }
      : project,
  ),
  outputDir: '../../test-results/cap',
});
