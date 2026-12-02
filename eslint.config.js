// ESLint security gate. Threshold: a rule at 'error' fails the build, 'warn' only reports.
// Severities follow measured precision on this codebase (evidence/measurements.md):
// precise rules gate, noisy rules warn so they do not teach the team to ignore the gate.
const js = require('@eslint/js');
const globals = require('globals');
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  { ignores: ['node_modules/**', 'reports/**', 'test-results/**'] },
  js.configs.recommended,
  pluginSecurity.configs.recommended,
  {
    languageOptions: { ecmaVersion: 2023, sourceType: 'commonjs', globals: { ...globals.node } },
    rules: {
      // GATE: no false positives in our runs, and the cost of a hit is a broken or unsafe route.
      'no-undef': 'error',                                  // caught receiptFsNotImported (fs never imported)
      'security/detect-eval-with-expression': 'error',
      'security/detect-non-literal-require': 'error',
      'security/detect-pseudoRandomBytes': 'error',
      'security/detect-buffer-noassert': 'error',
      'security/detect-new-buffer': 'error',
      'security/detect-bidi-characters': 'error',
      'security/detect-disable-mustache-escape': 'error',

      // WARN: pattern only, no data flow, so they fire on safe code too.
      'security/detect-child-process': 'warn',              // fires on validated /export as well
      'security/detect-non-literal-fs-filename': 'warn',    // fires on seed.js writing fixed receipts
      'security/detect-object-injection': 'warn',           // fires on constant keys in test helpers
      'security/detect-unsafe-regex': 'warn',
      'security/detect-non-literal-regexp': 'warn',
      'security/detect-possible-timing-attacks': 'warn',
      // Code quality, not security: report, do not block.
      'no-unused-vars': 'warn',
    },
  },
];
