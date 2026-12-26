# Changelog

## 1.0.0 — 2026-12-26
- CLI (`secret-scan`) + composite GitHub Action, zero dependencies, Node >= 18.
- Rules: AWS keys, GitHub tokens, OpenAI keys, Stripe keys, Slack tokens,
  private-key blocks, JWTs, hardcoded secret assignments (entropy +
  placeholder filtering), committed `.env` warning.
- Redacted output in text / JSON / Markdown; `file:line`, severity, fix advice.
- Respects `.gitignore`-ish ignores; skips `.git`, `node_modules`, binaries,
  large files and lockfiles (optional).
- Allowlist via `.secret-scan-allow` and inline `secret-scan:allow`.
- Exit 1 on findings, configurable with `--fail-on`.
