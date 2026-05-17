# MergeGuard

MergeGuard is a GitHub App MVP for teams that want engineers to use Codex, Cursor, Claude Code, and other coding agents aggressively without turning every merge into an audit, resilience, security, or production-risk surprise.

It reviews pull requests for fintech-specific operational and compliance risk, maps changed files to critical service areas, creates an audit-ready change-control record, comments on the PR, and can fail a GitHub check for risky merges.

## MVP Capabilities

- Reads changed files from GitHub pull request events.
- Maps file paths to services and controls from `.mergeguard.yml`.
- Detects fintech risk categories such as payments, ledger, reconciliation, PII, AML, authentication, rollback, migrations, and third-party dependency changes.
- Generates a PR comment with touched domains, detected risks, reviewer evidence, suggested tests, and an audit summary.
- Writes an audit record to `audit/*.json`.
- Creates a GitHub Check Run that can either flag or block high-risk PRs.
- Includes a local API and dashboard for dry runs and audit review.

## Quick Start

```bash
npm test
npm run analyze:fixture
npm start
```

The server starts on `http://localhost:8080`.

## Local API

Analyze a PR-like payload without GitHub:

```bash
curl -sS http://localhost:8080/api/analyze \
  -H 'Content-Type: application/json' \
  -d @examples/fixture-pr.json
```

View audit records:

```bash
curl -sS http://localhost:8080/api/audit
```

## GitHub App Setup

Create a GitHub App with these permissions:

- Pull requests: read
- Contents: read
- Issues: write
- Checks: write
- Metadata: read

Subscribe to these webhook events:

- Pull request

Set your webhook URL to:

```text
https://your-host.example.com/webhooks/github
```

Configure environment variables:

```bash
cp .env.example .env
```

Important settings:

- `MERGEGUARD_WEBHOOK_SECRET`: GitHub webhook secret.
- `GITHUB_APP_ID`: GitHub App ID.
- `GITHUB_PRIVATE_KEY_PATH`: path to the GitHub App private key.
- `MERGEGUARD_BLOCKING`: set to `true` to fail the GitHub check on high or critical risk.

## Policy File

Add `.mergeguard.yml` to each repository:

```yaml
services:
  payments-api:
    paths:
      - "services/payments/**"
    risk_level: high
    required_reviewers:
      - payments-owner
      - security

controls:
  idempotency:
    paths:
      - "**/payment*.ts"
      - "**/webhook*.ts"
    required_tests:
      - duplicate_webhook_delivery
      - retry_idempotency

  pii_logging:
    paths:
      - "**/logger*"
      - "**/audit*"
    required_reviewers:
      - data-protection
```

If no policy file exists, MergeGuard falls back to a fintech-oriented default policy.

## Risk Output Shape

MergeGuard produces PR comments like:

```text
Change Risk: HIGH

Touched domains:
- payments/reconciliation
- customer PII
- ledger posting path
- third-party API integration

Detected risks:
- Changes retry behaviour for payment capture
- Modifies idempotency key construction
- Alters customer data logging path
- No migration rollback detected

Required reviewer evidence:
- Payments domain owner approval
- Data protection review
- Test evidence for duplicate-payment scenario
- Rollback plan
```

## Project Structure

- `src/server.js`: HTTP server, webhook route, API routes, dashboard serving.
- `src/risk-engine.js`: policy mapping and risk classification.
- `src/policy.js`: focused `.mergeguard.yml` parser and default fintech policy.
- `src/github/client.js`: GitHub App auth, PR file reads, comments, checks.
- `src/audit.js`: audit record persistence.
- `src/renderer.js`: PR comment and GitHub Check output rendering.
- `public/`: lightweight local dashboard.
- `examples/`: example policy and PR fixture.
- `test/`: Node test runner coverage.
