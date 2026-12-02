/* global window -- page.evaluate() runs this callback in the browser */
// claimNoteNotExecuted: text a user types into a claim note must never run as script when the
// claim is viewed. Scanners do not read the .ejs templates, so a browser checks it.
const { test, expect } = require('@playwright/test');
const { tokenFor, clientFor, db, knownIssue } = require('./helpers');

test('claimNoteNotExecuted: a script in a claim note does not run on the claim page', async ({ page, context }) => {
  knownIssue('claimNoteNotExecuted');
  test.info().annotations.push({ type: 'CWE', description: 'CWE-79' }, { type: 'WSTG', description: 'WSTG-INPV-02' });

  const merchant = `xssTest-${Date.now()}`;
  const client = await clientFor('jdoe');
  await client.post('/claim/new', {
    form: { merchant, amount: '12.50', note: '<img src=x onerror="window.__xss = true">' }, maxRedirects: 0 });
  await client.dispose();

  const conn = db();
  const row = conn.prepare('SELECT id FROM claims WHERE merchant = ?').get(merchant);
  conn.close();
  expect(row, 'test claim was not created').toBeTruthy();

  await context.addCookies([{ name: 'token', value: await tokenFor('jdoe'), url: 'http://127.0.0.1:3000' }]);
  await page.goto(`/claim/${row.id}`);
  await expect(page.getByText(merchant)).toBeVisible();
  expect(await page.evaluate(() => window.__xss === true), 'note was executed as HTML/script').toBe(false);
});
