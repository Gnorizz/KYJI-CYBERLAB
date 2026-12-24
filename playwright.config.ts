import { defineConfig } from '@playwright/test';

/**
 * Playwright configuration for KYJI CYBERLAB.
 *
 * NOTE: End-to-end Electron tests launch the built desktop application
 * (dist-electron/main/index.cjs) via Playwright's `_electron` API. They require
 * a real Electron binary, rebuilt native modules for Electron's ABI, and a
 * display server (or xvfb-run on headless Linux). They are NOT executed in
 * environments lacking those prerequisites.
 */
export default defineConfig({
  testDir: './tests/e2e',
  timeout: 30_000,
  retries: 0,
  workers: 1,
  reporter: [['list']],
  use: {
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
});
