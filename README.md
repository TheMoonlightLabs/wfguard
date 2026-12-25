# wfguard

Zero-dependency GitHub Actions workflow security & supply-chain auditor.

Catches **Pwn Requests (`pull_request_target` + PR checkout)**, **shell script injection**, **unpinned third-party actions**, **overly broad `GITHUB_TOKEN` permissions**, **hardcoded secrets**, **missing `persist-credentials: false`**, **self-hosted PR runner exposure**, and **missing `timeout-minutes`**.

## Quick Start (CLI)

```bash
node src/cli.js .github/workflows/
node src/cli.js .github/workflows/ci.yml --format sarif --fail-on high
node src/cli.js --list-rules
```

## Rules (12 Built-in)

| Rule | Severity | CWE | Summary |
| --- | --- | --- | --- |
| `WFG001` | Critical | CWE-94 | `pull_request_target` with untrusted PR head checkout (Pwn Request) |
| `WFG002` | High | CWE-78 | Script injection via untrusted GitHub event context in `run:` |
| `WFG003` | High | CWE-829 | Unpinned third-party action (mutable tag/branch instead of 40-char SHA) |
| `WFG004` | High | CWE-250 | Overly broad (`write-all`) or missing top-level `permissions:` |
| `WFG005` | Critical | CWE-798 | Hardcoded secret or credential pattern in workflow |
| `WFG006` | Medium | CWE-522 | `actions/checkout` without `persist-credentials: false` |
| `WFG007` | Medium | CWE-400 | Job missing `timeout-minutes` |
| `WFG008` | High | CWE-94 | `workflow_run` trigger downloading untrusted artifacts |
| `WFG009` | Medium | CWE-284 | `self-hosted` runner on public PR trigger |
| `WFG010` | Low | CWE-829 | Unpinned container image (missing `@sha256:` digest) |
| `WFG011` | Medium | CWE-78 | Untrusted event data written to `$GITHUB_ENV` or `$GITHUB_PATH` |
| `WFG012` | Low | CWE-1104 | Deprecated GitHub-hosted runner image |

## Run Tests

```bash
npm test
```

## Architecture

- `src/yaml-parser.js` — Zero-dependency, line-number-preserving YAML parser for GitHub Actions.
- `src/rules.js` — 12 security & reliability rules with CWE metadata and copyable fix snippets.
- `src/analyzer.js` — Scoring engine (0–100 / Grade A–F) and SARIF 2.1.0 exporter.
- `src/cli.js` — Node.js CLI with `text`, `json`, and `sarif` output formats.
- `worker/index.js` — Cloudflare Worker API (`POST /api/audit`, `GET /api/audit-repo?repo=owner/repo`, `GET /api/rules`).
- `docs/index.html` — Interactive GitHub Pages web auditor.
