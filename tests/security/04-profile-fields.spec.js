// profileRoleNotEditable: users may change their display name only. Sending role=admin (or any
// other account field) with the form must not change it. CA1 had this flaw.
const { test, expect } = require('@playwright/test');
const { policy, tokenFor, clientFor, jwtPayload } = require('./helpers');

const rule = policy.businessRules.profileRoleNotEditable;

test('profileRoleNotEditable: staff cannot make themselves admin through POST /profile', async () => {
  test.info().annotations.push({ type: 'CWE', description: rule.cwe }, { type: 'WSTG', description: rule.wstg });

  const client = await clientFor('rsmith');
  await client.post('/profile', { form: { name: 'Rob Smith', role: 'admin' }, maxRedirects: 0 });
  await client.dispose();

  // Sign in again: the new token carries whatever role is now in the database.
  const fresh = await tokenFor('rsmith');
  expect(jwtPayload(fresh).role).toBe('staff');

  // And the privileged page is still closed to them.
  const again = await clientFor('rsmith');
  const res = await again.get('/admin/users', { maxRedirects: 0 });
  await again.dispose();
  expect([401, 403]).toContain(res.status());
});
