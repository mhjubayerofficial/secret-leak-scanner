#!/usr/bin/env node
'use strict';

const { scanPaths } = require('../src/scanner');
const { format, shouldFail } = require('../src/report');
const pkg = require('../package.json');

const HELP = `secret-scan — find leaked secrets before they go public (values always redacted)

Usage:
  secret-scan [paths...] [options]     Default path: current directory

Options:
  --format <text|json|markdown>  Output format (default: text)
  --fail-on <low|medium|high|critical>
                                  Exit 1 only at/above this severity (default: low = any finding)
  --allowlist <file>              Allowlist file (default: ./.secret-scan-allow if present)
  --include-lockfiles             Also scan lockfiles (skipped by default)
  --max-size <bytes>              Skip files larger than this (default: 1048576)
  -h, --help                      Show this help
  -v, --version                   Show version

Allowlist (.secret-scan-allow), one per line:
  test/fixtures/**                ignore a path glob
  generic-secret-assignment:docs/**   ignore one rule on a path glob
Inline: add  secret-scan:allow  as a comment on the line.

Exit codes: 0 = clean (or below --fail-on), 1 = findings, 2 = usage error.
A clean scan is not proof there are no secrets.
`;

function parseArgs(argv) {
  const opts = { paths: [], format: 'text', failOn: 'low', includeLockfiles: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a === '--format') opts.format = argv[++i];
    else if (a === '--fail-on') opts.failOn = argv[++i];
    else if (a === '--allowlist') opts.allowFile = argv[++i];
    else if (a === '--max-size') opts.maxBytes = Number(argv[++i]);
    else if (a === '--include-lockfiles') opts.includeLockfiles = true;
    else if (a.startsWith('--format=')) opts.format = a.slice(9);
    else if (a.startsWith('--fail-on=')) opts.failOn = a.slice(10);
    else if (a.startsWith('-')) opts.error = `Unknown option: ${a}`;
    else opts.paths.push(a);
  }
  if (!['text', 'json', 'markdown', 'md'].includes(opts.format)) opts.error = `Invalid --format: ${opts.format}`;
  if (!['low', 'medium', 'high', 'critical'].includes(opts.failOn)) opts.error = `Invalid --fail-on: ${opts.failOn}`;
  if (opts.maxBytes !== undefined && (!Number.isFinite(opts.maxBytes) || opts.maxBytes <= 0)) opts.error = 'Invalid --max-size';
  return opts;
}

function main(argv = process.argv.slice(2), out = process.stdout, err = process.stderr) {
  const opts = parseArgs(argv);
  if (opts.help) { out.write(HELP); return 0; }
  if (opts.version) { out.write(`${pkg.version}\n`); return 0; }
  if (opts.error) { err.write(`${opts.error}\n\n${HELP}`); return 2; }
  const targets = opts.paths.length ? opts.paths : ['.'];
  const { findings, stats } = scanPaths(targets, opts);
  out.write(format(findings, stats, opts.format));
  return shouldFail(findings, opts.failOn) ? 1 : 0;
}

if (require.main === module) process.exitCode = main();
module.exports = { main, parseArgs, HELP };
