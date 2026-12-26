'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const BIN = path.join(__dirname, '..', 'bin', 'secret-scan.js');
function fixture(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-cli-'));
  for (const [name, content] of Object.entries(files)) {
    const p = path.join(dir, name);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  return dir;
}
const run = (cwd, args) => spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8' });

test('CLI: clean fixture exits 0', () => {
  const dir = fixture({ 'app.js': 'const k = process.env.API_KEY;\n', '.env.example': 'API_KEY=your_key_here\n' });
  const r = run(dir, ['.']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /No leaked secrets/);
});
test('CLI: dirty fixture exits 1, redacted, file:line shown', () => {
  const dir = fixture({ 'src/config.js': 'clean\nconst t = "ghp_' + 'A'.repeat(36) + '";\n' });
  const r = run(dir, ['.']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /src\/config\.js:2/);
  assert.ok(!r.stdout.includes('ghp_' + 'A'.repeat(36)));
});
test('CLI: --format json parses and --fail-on can downgrade', () => {
  const dir = fixture({ 'a.js': 'xoxb-' + '1'.repeat(12) + '-' + 'E'.repeat(16) + '\n' });
  const r = run(dir, ['.', '--format', 'json']);
  assert.equal(r.status, 1);
  assert.equal(JSON.parse(r.stdout).summary.total, 1);
  assert.equal(run(dir, ['.', '--fail-on', 'critical']).status, 0); // slack = high
});
test('CLI: --help, --version, bad option exit codes', () => {
  const dir = fixture({});
  assert.match(run(dir, ['--help']).stdout, /secret-scan/);
  assert.equal(run(dir, ['--help']).status, 0);
  assert.match(run(dir, ['--version']).stdout, /^\d+\.\d+\.\d+/);
  assert.equal(run(dir, ['--bogus']).status, 2);
  assert.equal(run(dir, ['--format', 'yaml']).status, 2);
});
test('CLI: committed .env flagged end-to-end', () => {
  const dir = fixture({ '.env': 'DB_PASSWORD=Tr0ub4dor&3xtraLong99\n' });
  const r = run(dir, ['.']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /env-file-committed/);
});
test('package.json bin points at an executable file; action.yml is composite', () => {
  const pkg = require('../package.json');
  assert.equal(pkg.bin['secret-scan'], 'bin/secret-scan.js');
  assert.equal(pkg.engines.node, '>=18');
  assert.deepEqual(pkg.dependencies || {}, {});
  const action = fs.readFileSync(path.join(__dirname, '..', 'action.yml'), 'utf8');
  assert.match(action, /using: composite/);
  assert.match(action, /fail-on/);
  execFileSync(process.execPath, ['--check', BIN]);
});
