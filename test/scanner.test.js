'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanPaths, parseAllowlist, globToRegExp } = require('../src/scanner');
const { format, shouldFail } = require('../src/report');

function fixture(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-'));
  for (const [name, content] of Object.entries(files)) {
    const p = path.join(dir, name);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  return dir;
}
const FAKE = 'const k = "AKIA' + 'F'.repeat(16) + '";\n';

test('scans a directory recursively', () => {
  const dir = fixture({ 'src/a.js': FAKE, 'src/deep/b.js': 'clean\n', 'README.md': 'hi\n' });
  const { findings, stats } = scanPaths(['.'], { cwd: dir });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, 'src/a.js');
  assert.equal(stats.filesScanned, 3);
});
test('skips .git and node_modules', () => {
  const dir = fixture({ '.git/config': FAKE, 'node_modules/pkg/index.js': FAKE, 'app.js': 'clean\n' });
  assert.equal(scanPaths(['.'], { cwd: dir }).findings.length, 0);
});
test('respects .gitignore patterns', () => {
  const dir = fixture({ '.gitignore': 'ignored/\n*.local.js\n', 'ignored/a.js': FAKE, 'x.local.js': FAKE, 'app.js': FAKE });
  const { findings } = scanPaths(['.'], { cwd: dir });
  assert.deepEqual(findings.map((f) => f.file), ['app.js']);
});
test('skips binary files and binary extensions', () => {
  const dir = fixture({ 'img.png': FAKE, 'data.bin': Buffer.from([0, 1, 2, ...Buffer.from(FAKE)]) });
  assert.equal(scanPaths(['.'], { cwd: dir }).findings.length, 0);
});
test('skips lockfiles unless asked', () => {
  const dir = fixture({ 'package-lock.json': FAKE });
  assert.equal(scanPaths(['.'], { cwd: dir }).findings.length, 0);
  assert.equal(scanPaths(['.'], { cwd: dir, includeLockfiles: true }).findings.length, 1);
});
test('allowlist file: path glob and rule:path', () => {
  const dir = fixture({
    '.secret-scan-allow': '# fixtures\nfixtures/**\naws-access-key-id:docs/*.md\n',
    'fixtures/a.js': FAKE, 'docs/b.md': FAKE, 'src/c.js': FAKE,
  });
  const { findings } = scanPaths(['.'], { cwd: dir });
  assert.deepEqual(findings.map((f) => f.file), ['src/c.js']);
});
test('parseAllowlist + glob matching', () => {
  const entries = parseAllowlist('test/**\n# comment\n\njwt:docs/*.md\n');
  assert.equal(entries.length, 2);
  assert.ok(globToRegExp('src/*.js').test('src/a.js'));
  assert.ok(!globToRegExp('src/*.js').test('src/deep/a.js'));
  assert.ok(globToRegExp('src/**').test('src/deep/a.js'));
});
test('max-size skips large files', () => {
  const dir = fixture({ 'big.js': FAKE + 'x'.repeat(5000) });
  assert.equal(scanPaths(['.'], { cwd: dir, maxBytes: 100 }).findings.length, 0);
});
test('single file target and missing target do not crash', () => {
  const dir = fixture({ 'a.js': FAKE });
  assert.equal(scanPaths(['a.js'], { cwd: dir }).findings.length, 1);
  assert.equal(scanPaths(['nope.js'], { cwd: dir }).findings.length, 0);
});
test('reports: text/json/markdown, redacted, clean message honest', () => {
  const dir = fixture({ 'a.js': FAKE });
  const { findings, stats } = scanPaths(['.'], { cwd: dir });
  for (const fmt of ['text', 'json', 'markdown']) {
    const out = format(findings, stats, fmt);
    assert.ok(!out.includes('AKIA' + 'F'.repeat(16)), fmt);
    assert.ok(out.includes('a.js'), fmt);
  }
  const parsed = JSON.parse(format(findings, stats, 'json'));
  assert.equal(parsed.summary.bySeverity.critical, 1);
  assert.match(format([], stats, 'text'), /not proof/);
});
test('shouldFail respects severity threshold', () => {
  const high = [{ severity: 'high' }];
  assert.equal(shouldFail(high, 'low'), true);
  assert.equal(shouldFail(high, 'high'), true);
  assert.equal(shouldFail(high, 'critical'), false);
  assert.equal(shouldFail([], 'low'), false);
});
