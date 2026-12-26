'use strict';

// Every example secret in this repo's tests/fixtures is fictional and
// pattern-shaped only. Never put a real credential in a test.

const ROTATE = 'Rotate/revoke this credential now — deleting the line is not enough, it stays in git history. Move the new value to an environment variable or secret manager.';
const GENERIC_ADVICE = 'Move this value to an environment variable or secret manager, rotate it if it was ever committed, and purge it from git history.';

const RULES = [
  {
    id: 'aws-access-key-id',
    name: 'AWS access key ID',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
    advice: ROTATE,
  },
  {
    id: 'aws-secret-access-key',
    name: 'AWS secret access key assignment',
    severity: 'critical',
    regex: /aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    secretGroup: 1,
    advice: ROTATE,
  },
  {
    id: 'github-token',
    name: 'GitHub token',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g,
    advice: ROTATE,
  },
  {
    id: 'openai-api-key',
    name: 'OpenAI API key',
    severity: 'critical',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    // Stripe keys also start sk_ (underscore), so no clash. Require a long
    // mixed token so short "sk-..." words in prose do not fire.
    validate: (m) => m.length >= 32 && /[0-9]/.test(m) && /[A-Za-z]/.test(m),
    advice: ROTATE,
  },
  {
    id: 'stripe-secret-key',
    name: 'Stripe secret key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    advice: ROTATE,
  },
  {
    id: 'slack-token',
    name: 'Slack token',
    severity: 'high',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    advice: ROTATE,
  },
  {
    id: 'private-key',
    name: 'Private key block',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    advice: 'Remove the key file from the repo, generate a new key pair, revoke the old public key everywhere it was trusted, and purge git history.',
  },
  {
    id: 'jwt',
    name: 'JSON Web Token (JWT)',
    severity: 'high',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    advice: 'Treat this token as compromised: revoke the session/token if possible and check what it grants. Never commit bearer tokens.',
  },
  {
    id: 'generic-secret-assignment',
    name: 'Hardcoded secret assignment',
    severity: 'high',
    regex: /\b([A-Za-z0-9_-]*(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|auth[_-]?token|access[_-]?key|client[_-]?secret))\b\s*[:=]\s*(['"`])((?:(?!\2).){8,}?)\2/gi,
    secretGroup: 3,
    generic: true,
    advice: GENERIC_ADVICE,
  },
  {
    id: 'generic-secret-assignment',
    name: 'Hardcoded secret assignment (unquoted)',
    severity: 'high',
    regex: /^\s*(?:export\s+)?([A-Za-z0-9_-]*(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|auth[_-]?token|access[_-]?key|client[_-]?secret))\s*[:=]\s*([^\s#'"`]{8,})\s*$/gi,
    secretGroup: 2,
    generic: true,
    advice: GENERIC_ADVICE,
  },
];

const SEVERITY_ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

const PLACEHOLDER_PATTERNS = [
  /example/i, /placeholder/i, /changeme/i, /your[_-]/i, /your /i,
  /\btest\b/i, /testing/i, /dummy/i, /\bfake\b/i, /sample/i,
  /xxxx/i, /\.\.\./, /<[^>]+>/, /\{\{.*\}\}/, /\$\{.*\}/,
  /process\.env/i, /os\.environ/i, /getenv/i, /^null$/i, /^undefined$/i,
  /^true$/i, /^false$/i, /redacted/i, /\*{3,}/, /^0+$/, /^1+$/,
  /password123/i, /^admin$/i, /^letmein$/i, /insert[_-]/i, /replace[_-]/i,
  /todo/i, /n\/a/i, /none/i,
];

function isPlaceholder(value) {
  if (!value) return true;
  const v = String(value).trim();
  if (v.length < 8) return true;
  return PLACEHOLDER_PATTERNS.some((re) => re.test(v));
}

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Generic assignments need either decent entropy or a long passphrase-like
// value; short low-entropy strings ("hunter22") are usually examples.
function genericLooksReal(value) {
  if (isPlaceholder(value)) return false;
  if (/^(.)\1+$/.test(value)) return false;
  const entropy = shannonEntropy(value);
  if (value.length >= 16 && entropy >= 2.8) return true;
  if (value.length >= 10 && entropy >= 3.2) return true;
  if (value.length >= 8 && entropy >= 3.6 && /[0-9]/.test(value) && /[A-Za-z]/.test(value)) return true;
  return false;
}

function redact(secret) {
  const s = String(secret);
  if (s.startsWith('-----BEGIN')) return '-----BEGIN … PRIVATE KEY-----';
  if (s.length <= 8) return '****';
  return `${s.slice(0, 4)}****${s.slice(-2)} (len ${s.length})`;
}

module.exports = { RULES, SEVERITY_ORDER, isPlaceholder, shannonEntropy, genericLooksReal, redact, ROTATE };
