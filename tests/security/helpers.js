// Shared helpers for the custom security tests.
const { request, test } = require('@playwright/test');
const path = require('path');
const Database = require('better-sqlite3');

const BASE = 'http://127.0.0.1:3000';
const policy = require('../../policy/access-policy.json');
const knownIssues = require('../../policy/known-issues.json').issues;

// Seeded demo accounts from seed.js. Fake data, documented in the README.
const PASSWORDS = { jdoe: 'password1', rsmith: 'letmein', achen: 'Summer2026', admin: 'admin' };

// Log in and return the session cookie value. The app sets the cookie with the
// Secure flag, so an HTTP client will not send it back on its own. We pass it
// explicitly instead of weakening the app.
async function tokenFor(user) {
  const ctx = await request.newContext({ baseURL: BASE });
  const res = await ctx.post('/login', { form: { username: user, password: PASSWORDS[user] }, maxRedirects: 0 });
  const cookie = res.headersArray().find((h) => h.name.toLowerCase() === 'set-cookie' && /^token=/.test(h.value));
  await ctx.dispose();
  if (!cookie) throw new Error(`login failed for ${user} (status ${res.status()})`);
  return cookie.value.split(';')[0].slice('token='.length);
}

// An HTTP client acting as one subject: 'anon' or a seeded username.
async function clientFor(who) {
  const headers = who === 'anon' ? {} : { cookie: `token=${await tokenFor(who)}` };
  return request.newContext({ baseURL: BASE, extraHTTPHeaders: headers });
}

// Does the policy allow this subject? Entries are 'user:<name>' or 'role:<role>'.
function allowed(rule, who) {
  if (who === 'anon') return false;
  const role = policy.subjects[who].role;
  return rule.allow.includes(`user:${who}`) || rule.allow.includes(`role:${role}`);
}

// Read-only look at the test database, to check what was really stored.
function db() {
  return new Database(path.join(__dirname, '..', '..', 'expenses.db'), { readonly: true });
}

function jwtPayload(token) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
}

// Accepted risk: if this test is listed in policy/known-issues.json and the review
// date has not passed, mark it expected-to-fail. It still runs. If it starts
// passing (bug fixed) or the review date passes, the build fails again.
function knownIssue(testKey) {
  const issue = knownIssues.find((i) => (i.tests || []).includes(testKey));
  if (!issue) return;
  if (new Date(issue.review_by) < new Date()) return;
  test.info().annotations.push({ type: 'known-issue', description: `${issue.id} until ${issue.review_by}: ${issue.reason}` });
  test.fail(true, `${issue.id}: accepted until ${issue.review_by}`);
}

module.exports = { knownIssue, policy, PASSWORDS, tokenFor, clientFor, allowed, db, jwtPayload };
