// Custom security tests. Playwright seeds a throwaway database and starts the
// real, unmodified app, then the tests talk to it over HTTP (and one browser test).
const { defineConfig } = require('@playwright/test');

const PORT = 3000; // server.js binds 127.0.0.1:3000 and cannot be changed

module.exports = defineConfig({
  testDir: 'tests/security',
  fullyParallel: false,
  workers: 1,                       // one shared database, so run in a fixed order
  retries: 0,                       // a security test that passes on retry is still a finding
  forbidOnly: !!process.env.CI,
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'reports/playwright' }],
             ['junit', { outputFile: 'reports/junit.xml' }]],
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: 'retain-on-failure' },
  // One project, files numbered so read-only checks run before tests that change
  // data (profile, new claims). A failure in one file never stops the others.
  projects: [{ name: 'security', testMatch: /\d\d-.*\.spec\.js/ }],
  webServer: {
    command: 'node seed.js && node server.js',
    url: `http://127.0.0.1:${PORT}/login`,
    reuseExistingServer: false,
    timeout: 60_000,
    // Test-only value. The app refuses to start without one. Not a real secret.
    env: { JWT_SECRET: process.env.JWT_SECRET || 'playwright-test-only' },
  },
});
