'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { RULES, genericLooksReal, redact } = require('./rules');

const ALWAYS_IGNORE_DIRS = new Set(['.git', 'node_modules', '.svn', '.hg', 'vendor', 'dist', 'build', '.next', '__pycache__']);
const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.tar',
  '.mp4', '.mp3', '.wav', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.exe', '.dll',
  '.so', '.dylib', '.class', '.jar', '.wasm', '.bin', '.dat', '.db', '.sqlite',
]);
const LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'poetry.lock']);
const ENV_SAFE = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist']);
const DEFAULT_MAX_BYTES = 1024 * 1024;

function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; }
      else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

// .secret-scan-allow lines:  path/glob   or   rule-id:path/glob   (# = comment)
function parseAllowlist(text) {
  const entries = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^([a-z0-9-]+):(.+)$/);
    if (m && !m[2].startsWith('//')) entries.push({ rule: m[1], regex: globToRegExp(m[2].trim()) });
    else entries.push({ rule: null, regex: globToRegExp(line) });
  }
  return entries;
}

function isAllowed(entries, ruleId, relPath) {
  return entries.some((e) => (!e.rule || e.rule === ruleId) && e.regex.test(relPath));
}

// Minimal .gitignore-ish support: comments, dir/, *.ext, plain names, /anchored.
function parseGitignore(text) {
  const patterns = [];
  for (const raw of String(text).split(/\r?\n/)) {
    let line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    const dirOnly = line.endsWith('/');
    if (dirOnly) line = line.slice(0, -1);
    if (line.startsWith('/')) line = line.slice(1);
    patterns.push({ dirOnly, regex: globToRegExp(line.includes('/') ? line : `**/${line}`), raw: line });
  }
  return patterns;
}

function gitignored(patterns, relPath, isDir) {
  return patterns.some((p) => {
    if (p.dirOnly && !isDir && !relPath.includes('/')) return false;
    return p.regex.test(relPath) || p.regex.test(`${relPath}/x`.replace(/\/x$/, '')) ||
      relPath.split('/').some((_, i, parts) => p.regex.test(parts.slice(0, i + 1).join('/')));
  });
}

function scanText(text, relPath, options = {}) {
  const findings = [];
  const allowEntries = options.allowEntries || [];
  const lines = String(text).split(/\r?\n/);

  const base = path.posix.basename(relPath);
  if ((base === '.env' || base.startsWith('.env.')) && !ENV_SAFE.has(base)) {
    if (!isAllowed(allowEntries, 'env-file-committed', relPath)) {
      findings.push({
        rule: 'env-file-committed', name: 'Committed .env file', severity: 'high',
        file: relPath, line: 1, match: base,
        advice: 'Do not commit .env files. Add .env to .gitignore, commit only .env.example with placeholder values, and rotate anything real that was in it.',
      });
    }
  }

  lines.forEach((lineText, idx) => {
    if (/secret-scan:allow\b/.test(lineText)) return;
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(lineText)) !== null) {
        const secret = rule.secretGroup ? m[rule.secretGroup] : m[0];
        if (!secret) continue;
        if (rule.validate && !rule.validate(secret)) continue;
        if (rule.generic && !genericLooksReal(secret)) continue;
        if (isAllowed(allowEntries, rule.id, relPath)) continue;
        // Avoid double-reporting a generic assignment whose value is already
        // a specific-format secret on the same line.
        if (rule.generic && findings.some((f) => f.file === relPath && f.line === idx + 1 && f.rule !== 'env-file-committed')) continue;
        findings.push({
          rule: rule.id, name: rule.name, severity: rule.severity,
          file: relPath, line: idx + 1, match: redact(secret), advice: rule.advice,
        });
      }
    }
  });
  return findings;
}

function isBinary(buffer) {
  const sample = buffer.subarray(0, 8192);
  return sample.includes(0);
}

function scanPaths(targets, options = {}) {
  const cwd = options.cwd || process.cwd();
  const maxBytes = options.maxBytes || DEFAULT_MAX_BYTES;
  let allowEntries = options.allowEntries || [];
  const allowFile = options.allowFile || path.join(cwd, '.secret-scan-allow');
  if (!options.allowEntries && fs.existsSync(allowFile)) {
    allowEntries = parseAllowlist(fs.readFileSync(allowFile, 'utf8'));
  }

  const findings = [];
  const stats = { filesScanned: 0, filesSkipped: 0, bytesScanned: 0 };

  function scanFile(absPath, relPath) {
    const base = path.basename(absPath);
    if (!options.includeLockfiles && LOCKFILES.has(base)) { stats.filesSkipped++; return; }
    if (BINARY_EXTENSIONS.has(path.extname(base).toLowerCase())) { stats.filesSkipped++; return; }
    let buffer;
    try { buffer = fs.readFileSync(absPath); } catch { stats.filesSkipped++; return; }
    if (buffer.length > maxBytes || isBinary(buffer)) { stats.filesSkipped++; return; }
    stats.filesScanned++;
    stats.bytesScanned += buffer.length;
    findings.push(...scanText(buffer.toString('utf8'), relPath.split(path.sep).join('/'), { allowEntries }));
  }

  function walk(absPath, relBase, gitignorePatterns) {
    let stat;
    try { stat = fs.lstatSync(absPath); } catch { return; }
    if (stat.isSymbolicLink()) { stats.filesSkipped++; return; }
    if (stat.isFile()) { scanFile(absPath, relBase || path.basename(absPath)); return; }
    if (!stat.isDirectory()) return;

    let patterns = gitignorePatterns;
    const gi = path.join(absPath, '.gitignore');
    if (fs.existsSync(gi)) {
      const prefix = relBase ? `${relBase}/` : '';
      patterns = patterns.concat(parseGitignore(fs.readFileSync(gi, 'utf8')).map((p) => ({
        ...p, regex: globToRegExp(prefix + (p.raw.includes('/') ? p.raw : `**/${p.raw}`)),
      })));
    }
    for (const entry of fs.readdirSync(absPath).sort()) {
      const childAbs = path.join(absPath, entry);
      const childRel = relBase ? `${relBase}/${entry}` : entry;
      let childStat;
      try { childStat = fs.lstatSync(childAbs); } catch { continue; }
      if (childStat.isDirectory() && ALWAYS_IGNORE_DIRS.has(entry)) { stats.filesSkipped++; continue; }
      if (gitignored(patterns, childRel, childStat.isDirectory())) { stats.filesSkipped++; continue; }
      walk(childAbs, childRel, patterns);
    }
  }

  for (const target of targets) {
    const abs = path.resolve(cwd, target);
    const rel = path.relative(cwd, abs);
    walk(abs, rel.startsWith('..') ? path.basename(abs) : rel, []);
  }

  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule));
  return { findings, stats };
}

module.exports = { scanText, scanPaths, parseAllowlist, parseGitignore, globToRegExp, isAllowed };
