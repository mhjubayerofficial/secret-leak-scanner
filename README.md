# 🔐 Secret Leak Scanner

**Stop API keys, tokens and private keys from going public.** A zero-dependency
CLI + GitHub Action that scans your repo and fails CI when a leaked secret is
committed — with the value always redacted in the output.

Built in public by [MH Jubayer](https://github.com/mhjubayerofficial), a
cybersecurity student in Changzhou, China.

## Who is this for?

- **Developers & freelancers** who push code daily and can't afford a leaked
  AWS/Stripe/OpenAI key (bots scrape GitHub within minutes of a push).
- **Students & small teams** who want a real DevSecOps check in CI without
  installing heavyweight tooling or signing up for a service.
- **Anyone** who has ever typed a key into a config file "just for testing".

## Use cases

1. **Pre-push / CI gate** — every push and pull request is scanned; the job
   fails with `file:line`, the rule that matched, and how to fix it.
2. **Audit an old repo** — run it once locally before making a repo public.
3. **Client handover** — prove to a client that no credentials are in the code
   you are delivering (Markdown report included).

## Quick start — GitHub Action

```yaml
name: Secret scan
on: [push, pull_request]
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mhjubayerofficial/secret-leak-scanner@v1
        with:
          fail-on: high   # low (default) | medium | high | critical
```

## Quick start — CLI

```bash
npx secret-leak-scanner .                 # scan current directory
node bin/secret-scan.js src/ --format markdown
node bin/secret-scan.js . --fail-on critical
```

Requires Node ≥ 18. No dependencies, no network calls, nothing is uploaded.

## Example output

```text
🚨 2 potential leaked secret(s) found — values are redacted:

[CRITICAL] src/config.js:2  GitHub token (github-token)  ghp_****cd (len 40)
    Fix: Rotate/revoke this credential now — deleting the line is not enough,
    it stays in git history. Move the new value to an environment variable…
[HIGH] .env:1  Committed .env file (env-file-committed)  .env
    Fix: Do not commit .env files. Add .env to .gitignore…
```

Exit code is `1` when findings meet `--fail-on` (default: any finding), `0`
when clean, `2` on usage errors. Formats: `text`, `json`, `markdown`.

## What it detects

| Rule | Severity |
|---|---|
| AWS access key ID / secret access key | critical |
| GitHub tokens (`ghp_…`, `github_pat_…`, …) | critical |
| OpenAI API keys (`sk-…`, `sk-proj-…`) | critical |
| Stripe secret keys (`sk_live_…`, `rk_live_…`) | critical |
| Private key blocks (RSA/EC/OpenSSH/PGP) | critical |
| Slack tokens (`xoxb-…`, …) | high |
| JWTs | high |
| Hardcoded `api_key` / `password` / `secret` assignments (entropy + placeholder filtering) | high |
| Committed `.env` file (`.env.example` is fine) | high |

Placeholders are **not** flagged: `your_api_key_here`, `changeme`,
`example-…`, `test-…`, `<your-token>`, `${VAR}`, `process.env.API_KEY`, etc.

It respects `.gitignore`-style ignores and skips `.git`, `node_modules`,
binary files, files over 1 MB, and lockfiles (`--include-lockfiles` to scan
those too).

## Allowlisting false positives

`.secret-scan-allow` in the repo root, one entry per line:

```text
test/fixtures/**                  # ignore a path glob
generic-secret-assignment:docs/** # ignore one rule on a path glob
```

Or inline, on the line itself: `// secret-scan:allow test fixture`

## If it finds something

1. **Rotate/revoke the credential first.** Deleting the line does not help —
   the secret stays in git history and may already be scraped.
2. Move the new value to an environment variable or secret manager.
3. Purge history (`git filter-repo`) if the repo is/was public.
4. Add `.env` to `.gitignore`; commit only `.env.example` with placeholders.

## Limits — read this

- **A clean scan is not proof there are no secrets.** It means no *known
  patterns* matched in the files scanned. Split, encoded, or novel-format
  secrets can be missed.
- It scans the working tree, not full git history.
- Generic-assignment detection uses entropy heuristics: some real passwords
  look like placeholders and vice versa. Use the allowlist for fixtures.
- It never validates a credential against a provider (no network calls), so
  it cannot tell you whether a found key is still active. Assume it is.

## Development

```bash
npm test                  # node:test suite
node bin/secret-scan.js . # dogfood: scan this repo
```

MIT © MH Jubayer
