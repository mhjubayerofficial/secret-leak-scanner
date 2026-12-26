'use strict';

const { SEVERITY_ORDER } = require('./rules');

function summarize(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  return { total: findings.length, bySeverity };
}

function formatText(findings, stats) {
  if (!findings.length) {
    return `✅ No leaked secrets found (${stats.filesScanned} files scanned, ${stats.filesSkipped} skipped).\n` +
      'Note: a clean scan is not proof there are no secrets — it only means no known patterns matched.\n';
  }
  const lines = [`🚨 ${findings.length} potential leaked secret(s) found — values are redacted:\n`];
  for (const f of findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.file}:${f.line}  ${f.name} (${f.rule})  ${f.match}`);
    lines.push(`    Fix: ${f.advice}`);
  }
  const s = summarize(findings);
  lines.push(`\nSummary: ${s.total} finding(s) — critical ${s.bySeverity.critical}, high ${s.bySeverity.high}, medium ${s.bySeverity.medium}, low ${s.bySeverity.low}. Scanned ${stats.filesScanned} files, skipped ${stats.filesSkipped}.`);
  return lines.join('\n') + '\n';
}

function formatJson(findings, stats) {
  return JSON.stringify({ tool: 'secret-leak-scanner', summary: summarize(findings), stats, findings }, null, 2) + '\n';
}

function formatMarkdown(findings, stats) {
  const lines = ['## 🔐 Secret Leak Scanner', ''];
  if (!findings.length) {
    lines.push(`✅ No leaked secrets found (${stats.filesScanned} files scanned). A clean scan is not proof there are no secrets.`);
    return lines.join('\n') + '\n';
  }
  lines.push(`🚨 **${findings.length} potential leaked secret(s)** (values redacted):`, '');
  lines.push('| Severity | Location | Rule | Match |', '|---|---|---|---|');
  for (const f of findings) {
    lines.push(`| ${f.severity} | \`${f.file}:${f.line}\` | ${f.rule} | \`${f.match}\` |`);
  }
  lines.push('', 'Rotate/revoke every real credential above — deleting the line does not remove it from git history. Move values to environment variables or a secret manager.');
  return lines.join('\n') + '\n';
}

function format(findings, stats, fmt) {
  if (fmt === 'json') return formatJson(findings, stats);
  if (fmt === 'markdown' || fmt === 'md') return formatMarkdown(findings, stats);
  return formatText(findings, stats);
}

function shouldFail(findings, failOn) {
  const threshold = SEVERITY_ORDER[failOn] || SEVERITY_ORDER.low;
  return findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= threshold);
}

module.exports = { format, formatText, formatJson, formatMarkdown, summarize, shouldFail };
