// Access-control matrix generated from policy/access-policy.json.
// One test per rule per subject. Expectations come from the policy, not the code.
const { test, expect } = require('@playwright/test');
const { policy, clientFor, allowed, knownIssue } = require('./helpers');

// 401/403 are refusals. 404 only counts when the policy says hiding the record is fine:
// otherwise a route that crashes with 404 would look like a correct refusal.
const refusedCodes = (rule) => (rule.hide_existence ? [401, 403, 404] : [401, 403]);

for (const rule of policy.rules) {
  for (const who of Object.keys(policy.subjects)) {
    const expectAllow = allowed(rule, who);
    const title = `${rule.name} ${who} ${rule.method.toUpperCase()} ${rule.path} -> ${expectAllow ? 'allow' : 'deny'}`;

    test(title, async () => {
      knownIssue(`${rule.name} ${who}`);
      test.info().annotations.push(
        { type: 'CWE', description: rule.cwe },
        { type: 'WSTG', description: rule.wstg },
        { type: 'threat', description: rule.threat });

      const client = await clientFor(who);
      const res = await client[rule.method](rule.path, { form: rule.body, maxRedirects: 0 });
      const body = await res.text();
      await client.dispose();

      if (expectAllow) {
        expect([401, 403], `${who} should be allowed`).not.toContain(res.status());
        if (rule.marker) expect(body, 'allowed user should see the data').toContain(rule.marker);
      } else {
        expect(refusedCodes(rule), `${who} should be refused`).toContain(res.status());
        // Status alone is not enough: the protected data must not be in the response.
        if (rule.marker) expect(body).not.toContain(rule.marker);
      }
    });
  }
}
