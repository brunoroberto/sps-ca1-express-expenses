// claimAmountPositive: a claim amount must be a number greater than 0.
// Property-based: fast-check generates many wrong but well-formed amounts.
const { test, expect } = require('@playwright/test');
const fc = require('fast-check');
const { policy, clientFor, db, knownIssue } = require('./helpers');

const rule = policy.businessRules.claimAmountPositive;
const isValid = (v) => String(v).trim() !== '' && Number.isFinite(Number(v)) && Number(v) > 0;

const badAmount = fc.oneof(
  fc.integer({ max: 0 }),
  fc.double({ max: 0, noNaN: true }),
  fc.constantFrom('', ' ', 'abc', 'NaN', 'Infinity', '-Infinity', '1e999', '-0', '0.00', '5 euro'),
  fc.string(),
).filter((v) => !isValid(v));

const goodAmount = fc.integer({ min: 1, max: 1_000_000 }).map((c) => (c / 100).toFixed(2));

let n = 0;
async function submit(client, amount) {
  const merchant = `amountTest-${process.pid}-${n++}`;
  const res = await client.post('/claim/new', { form: { merchant, amount: String(amount), note: 'property test' }, maxRedirects: 0 });
  const conn = db();
  const stored = conn.prepare('SELECT count(*) AS c FROM claims WHERE merchant = ?').get(merchant).c;
  conn.close();
  return { status: res.status(), stored };
}

test.describe('claimAmountPositive', () => {
  test.beforeEach(() => {
    test.info().annotations.push({ type: 'CWE', description: rule.cwe }, { type: 'WSTG', description: rule.wstg });
  });

  test('invalid amounts are refused and never stored', async () => {
    knownIssue('claimAmountPositive invalid');
    const client = await clientFor('jdoe');
    await fc.assert(fc.asyncProperty(badAmount, async (amount) => {
      const { status, stored } = await submit(client, amount);
      expect(stored, `amount ${JSON.stringify(amount)} was stored`).toBe(0);
      expect(status).toBeGreaterThanOrEqual(400);
    }), { numRuns: 40, seed: 20261201 });
    await client.dispose();
  });

  // Guards against the lazy "fix" of refusing every claim.
  test('valid amounts are accepted and stored', async () => {
    const client = await clientFor('jdoe');
    await fc.assert(fc.asyncProperty(goodAmount, async (amount) => {
      const { status, stored } = await submit(client, amount);
      expect(status).toBe(302);
      expect(stored).toBe(1);
    }), { numRuns: 20, seed: 20261201 });
    await client.dispose();
  });
});
