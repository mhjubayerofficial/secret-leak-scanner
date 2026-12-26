'use strict';
// All secrets below are FICTIONAL and pattern-shaped only.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanText } = require('../src/scanner');
const { isPlaceholder, shannonEntropy, genericLooksReal, redact } = require('../src/rules');

const rulesIn = (text, file = 'src/app.js') => scanText(text, file).map((f) => f.rule);

test('detects AWS access key ID', () => {
  assert.deepEqual(rulesIn('const k = "AKIA' + 'F'.repeat(16) + '";'), ['aws-access-key-id']);
});
test('detects AWS secret assignment', () => {
  assert.ok(rulesIn('aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"').includes('aws-secret-access-key'));
});
test('detects GitHub classic and fine-grained tokens', () => {
  assert.deepEqual(rulesIn('ghp_' + 'A'.repeat(36)), ['github-token']);
  assert.deepEqual(rulesIn('github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789'), ['github-token']);
});
test('detects OpenAI key, ignores short sk- words', () => {
  assert.deepEqual(rulesIn('sk-' + 'B1'.repeat(16)), ['openai-api-key']);
  assert.deepEqual(rulesIn('use sk-learn for ML'), []);
});
test('detects Stripe live and test secret keys', () => {
  assert.deepEqual(rulesIn('sk_live_' + 'C'.repeat(24)), ['stripe-secret-key']);
  assert.deepEqual(rulesIn('rk_test_' + 'D'.repeat(24)), ['stripe-secret-key']);
  assert.deepEqual(rulesIn('pk_live_1234567890abcdefghij1234'), []); // publishable key is public
});
test('detects Slack token', () => {
  assert.deepEqual(rulesIn('xoxb-' + '1'.repeat(12) + '-' + 'E'.repeat(16)), ['slack-token']);
});
test('detects private key blocks', () => {
  assert.deepEqual(rulesIn('-----BEGIN RSA PRIVATE KEY-----'), ['private-key']);
  assert.deepEqual(rulesIn('-----BEGIN OPENSSH PRIVATE KEY-----'), ['private-key']);
  assert.deepEqual(rulesIn('-----BEGIN PUBLIC KEY-----'), []);
});
test('detects JWT', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  assert.deepEqual(rulesIn(`Authorization: Bearer ${jwt}`), ['jwt']);
});
test('detects hardcoded high-entropy api_key / password', () => {
  assert.deepEqual(rulesIn('api_key = "x9K2mQ7pL4vR8nT1wZ6b"'), ['generic-secret-assignment']);
  assert.deepEqual(rulesIn("password: 'Tr0ub4dor&3xtraLong99'"), ['generic-secret-assignment']);
});
test('placeholder values are not flagged', () => {
  for (const v of ['your_api_key_here', 'changeme123', 'example-key-12345', 'test-password-123', 'xxxxxxxxxxxx', '<your-token>', 'insert_key_here_1']) {
    assert.deepEqual(rulesIn(`api_key = "${v}"`), [], v);
  }
});
test('env-var reads are not flagged', () => {
  assert.deepEqual(rulesIn('apiKey: process.env.API_KEY,'), []);
  assert.deepEqual(rulesIn('password = os.environ["DB_PASSWORD"]'), []);
});
test('committed .env warned, .env.example not', () => {
  assert.ok(rulesIn('FOO=bar', '.env').includes('env-file-committed'));
  assert.ok(rulesIn('FOO=bar', 'config/.env.production').includes('env-file-committed'));
  assert.deepEqual(rulesIn('API_KEY=your_key_here', '.env.example'), []);
});
test('inline secret-scan:allow suppresses the line', () => {
  assert.deepEqual(rulesIn('const k = "AKIA' + 'F'.repeat(16) + '"; // secret-scan:allow fixture'), []);
});
test('output is redacted, never the full secret', () => {
  const [f] = scanText('ghp_' + 'A'.repeat(36), 'a.js');
  assert.ok(!f.match.includes('1234567890abcdefghij'));
  assert.match(f.match, /^ghp_\*\*\*\*/);
  assert.equal(f.line, 1);
  assert.equal(f.severity, 'critical');
  assert.match(f.advice, /Rotate/);
});
test('line numbers are correct', () => {
  const findings = scanText('clean\nclean\nsk_live_' + 'C'.repeat(24) + '\n', 'a.js');
  assert.equal(findings[0].line, 3);
});
test('generic value that is a known-format secret is reported once', () => {
  assert.deepEqual(rulesIn('api_key = "sk_live_' + 'C'.repeat(24) + '"'), ['stripe-secret-key']);
});
test('entropy and placeholder helpers', () => {
  assert.ok(shannonEntropy('aaaaaaaa') < shannonEntropy('aB3$xY9!qW'));
  assert.equal(isPlaceholder('your_token_here'), true);
  assert.equal(genericLooksReal('x9K2mQ7pL4vR8nT1wZ6b'), true);
  assert.equal(genericLooksReal('hunter22'), false);
  assert.equal(redact('short'), '****');
});
test('detects unquoted .env-style password, ignores placeholder', () => {
  assert.deepEqual(rulesIn('DB_PASSWORD=Tr0ub4dor&3xtraLong99', '.env'), ['env-file-committed', 'generic-secret-assignment']);
  assert.deepEqual(rulesIn('API_KEY=your_key_here', '.env.example'), []);
});
