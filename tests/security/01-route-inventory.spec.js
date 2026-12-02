// Route inventory: every route in server.js must be either public (listed in the policy)
// or protected by requireAuth, and every protected route must have a policy rule.
// "Adding a route means adding a row": a new route with no rule fails the build.
// Limitation: reads the source with a regex, so routes registered in other ways
// (router objects, loops) would be missed. Good enough for this single-file app.
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');
const { policy } = require('./helpers');

const SOURCE = path.join(__dirname, '..', '..', 'server.js');

function routes(src) {
  // Middleware text is captured up to the handler, and never past the next app.* call,
  // so one route can never borrow another route's requireAuth.
  const re = /app\.(get|post|put|patch|delete|all)\(\s*(['"`])([^'"`]+)\2\s*,((?:(?!app\.)[\s\S])*?)(?:async\s*)?\(\s*req\b/g;
  const found = [];
  for (const m of src.matchAll(re)) {
    const line = src.slice(0, m.index).split('\n').length;
    found.push({ route: `${m[1].toUpperCase()} ${m[3]}`, middleware: m[4], line });
  }
  return found;
}

const all = routes(fs.readFileSync(SOURCE, 'utf8'));
const publicRoutes = new Set(policy.public.routes);
const covered = new Set([...policy.rules, ...Object.values(policy.businessRules)].map((r) => r.route));

test('routeParserCoversAllRoutes: every route registration was understood', () => {
  // Every app.<method>( call must have been parsed. If someone registers a route in a
  // shape the parser does not understand, this fails instead of silently skipping it.
  const calls = fs.readFileSync(SOURCE, 'utf8').match(/app\.(get|post|put|patch|delete|all)\(/g) || [];
  expect(all.length).toBeGreaterThan(5);
  expect(all.length).toBe(calls.length);
});

for (const r of all) {
  test(`routeRequiresAuth ${r.route} (server.js:${r.line}) is public or uses requireAuth`, () => {
    test.info().annotations.push({ type: 'CWE', description: 'CWE-306' });
    if (publicRoutes.has(r.route)) return;
    expect(r.middleware, `${r.route} has no requireAuth`).toMatch(/\brequireAuth\b/);
  });

  test(`routeHasPolicyRule ${r.route} (server.js:${r.line}) has an access policy rule`, () => {
    test.info().annotations.push({ type: 'CWE', description: 'CWE-862' });
    if (publicRoutes.has(r.route)) return;
    expect(covered.has(r.route), `${r.route} has no rule in policy/access-policy.json`).toBe(true);
  });
}
