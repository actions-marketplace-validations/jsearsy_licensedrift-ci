# LicenseDrift CI

**Anti-AI OSS License-Drift & `MITNC-1.0` GitHub Marketplace App, CLI, GitHub Action, and Instant Web Scanner.**

Built with pure **Node.js 22 ESM** and **zero external runtime dependencies** — instant cold starts, deterministic tests, and slim Alpine container builds.

---

## What It Detects

| Severity | Examples | Policy Action |
|---|---|---|
| `CRITICAL_DRIFT` | `MITNC-1.0`, `MITNC-1.1` ("MIT + NO CLAUDE"), LLM / coding-agent prohibition riders in raw text, silent drift from OSI -> non-OSI, metadata/text mismatches, **GPLv3 §7** additional-restriction conflicts | Blocks merge (`--fail-on critical`), emits Check Run `failure` + auto-pin fix |
| `HIGH_POLICY_BLOCK` | `SSPL-1.0`, `BSL-1.1` / `BUSL-1.1`, `Elastic-2.0`, `Commons-Clause`, `AGPL-3.0`, `FSL-1.1`, **Apache Category-X** violations | Blocks merge (`--fail-on high`), emits Check Run `failure` + auto-pin fix |
| `WARN_CUSTOM_TEXT` | `NOASSERTION`, `SEE LICENSE IN ...`, `UNLICENSED`, custom non-standard restrictive clauses | Flags warning (`--fail-on warn`), Check Run `neutral` |
| `CLEAN_OSI` | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `BSL-1.0` (Boost), etc. | Passes (`PASS`) |

### Supported Lockfiles & Manifests
- `package-lock.json` (lockfileVersion 2 & 3, plus v1 fallback)
- `package.json`
- `Cargo.lock` (TOML `[[package]]` blocks)
- `requirements.txt` (PEP 508 specifiers, extras, markers, hashes, inline comments)
- `go.mod` (`require` single-line & block syntax, `replace`, `// indirect`)
- Raw `LICENSE` text files (`--license-text` / Web UI `Raw LICENSE Text` mode)

---

## Quick Start

### 1. Run Tests
```bash
npm test
```

### 2. Start the Instant Web Scanner & Webhook Server
```bash
GITHUB_WEBHOOK_SECRET="whsec_your_secret_here" PORT=8080 npm start
```
Endpoints:
- `GET /` — Instant Web Scanner UI (dark/light theme, built-in `MITNC-1.0` / Cargo / Python / Go demos, Marketplace pricing CTA)
- `POST /api/scan` — JSON scanning API (`{ content, filename, format, policy, baselineContent, liveLookup }`)
- `POST /webhooks/github` — Timing-safe HMAC-SHA256 verified webhook handler (`pull_request`, `marketplace_purchase`, `ping`)
- `GET /health` — Health check JSON

### 3. Run the CLI Locally or in CI
```bash
# Scan a lockfile and fail CI on critical anti-AI / MITNC-1.0 drift
node bin/licensedrift.mjs --file package-lock.json --fail-on critical

# Compare against a baseline lockfile to detect silent license transitions
node bin/licensedrift.mjs --file package-lock.json --baseline main-package-lock.json --format markdown

# Enforce Apache Category-X strictness
node bin/licensedrift.mjs --file Cargo.lock --policy apache-cat-x --fail-on high

# Try the built-in MITNC-1.0 demo immediately
node bin/licensedrift.mjs --demo mitnc-npm --format text
```

### 4. Drop-In GitHub Action (GitHub Marketplace)
Try the **Instant Web Scanner** live at **https://licensedrift-ci.cloud.run**, or add to `.github/workflows/licensedrift.yml`:
```yaml
name: LicenseDrift CI
on: [pull_request]

jobs:
  license-drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: LicenseDrift CI Gate
        uses: jsearsy/licensedrift-ci@v1
        with:
          file: package-lock.json
          fail-on: critical
          policy: default
```

---

## Docker & Cloud Deployment

### Build & Run Locally with Docker
```bash
docker build -t licensedrift-ci:1.0.0 .
docker run --rm -p 8080:8080 \
  -e GITHUB_WEBHOOK_SECRET="whsec_replace_me" \
  licensedrift-ci:1.0.0
```

### Deploy to Google Cloud Run
```bash
gcloud run deploy licensedrift-ci \
  --source . \
  --region us-east1 \
  --allow-unauthenticated \
  --set-env-vars "NODE_ENV=production,GITHUB_WEBHOOK_SECRET=whsec_replace_me"
```

### Wire Up Your GitHub App
1. Create a GitHub App using the permissions & webhook events listed in [`marketplace-listing.md`](./marketplace-listing.md).
2. Set the Webhook URL to `https://<your-cloud-run-url>/webhooks/github` and configure the matching `GITHUB_WEBHOOK_SECRET`.
3. Subscribe to `pull_request` and `marketplace_purchase`.
4. Submit your GitHub Marketplace listing using the copy and pricing tiers ($0 Free / $49 Team / $199 Org) in [`marketplace-listing.md`](./marketplace-listing.md).
