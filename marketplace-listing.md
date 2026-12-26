# GitHub Marketplace Listing Copy — LicenseDrift CI

## App Name
**LicenseDrift CI**

## Tagline (Short Description)
Block `MITNC-1.0` ("MIT + NO CLAUDE"), anti-AI coding-agent riders, and silent OSS license drift in every PR — with instant auto-pinning fixes.

## Categories
- Primary: **Security**
- Secondary: **Dependency management** / **Code quality**

---

## Detailed Description (Copy-Ready for GitHub Marketplace)

### Stop Silent License Drift Before It Reaches Production

A routine `npm update` or Dependabot bump can quietly turn an `MIT` or `Apache-2.0` dependency into **`MITNC-1.0` ("MIT + NO CLAUDE")**, a custom **anti-AI / LLM coding-agent ban**, **`SSPL-1.0`**, **`BSL-1.1`**, **`Elastic-2.0`**, **`Commons-Clause`**, or an opaque **`NOASSERTION`**.

Traditional SPDX scanners miss custom text riders appended to MIT templates and fail to tell engineers *which prior version was clean*. **LicenseDrift CI** catches both SPDX identifier drift and raw-text anti-AI riders in milliseconds, annotates the exact lockfile line in your Pull Request Check Run, and outputs copy-paste **Auto-Pinning Remediation** commands to revert back to the last OSI-approved release.

### Key Capabilities
- **Anti-AI & `MITNC-1.0` / `MITNC-1.1` Fingerprinting:** Detects "MIT + NO CLAUDE", LLM/coding-agent bans, and non-OSI field-of-use clauses in both package metadata and raw `LICENSE` text — even when disguised behind `NOASSERTION` or a misleading `"license": "MIT"` field.
- **Multi-Ecosystem Lockfile Parsing:** Native, zero-dependency parsers for `package-lock.json` (v2 & v3), `package.json`, `Cargo.lock`, `requirements.txt`, and `go.mod`.
- **Legal Compatibility Gates:** Automatically flags **GPLv3 §7** additional-restriction conflicts and **Apache Legal Category-X** violations (`AGPL-3.0`, `SSPL-1.0`, `BSL-1.1`, `Elastic-2.0`, `Commons-Clause`, `MITNC-1.0`).
- **One-Click Auto-Pinning Patches:** Generates exact `npm install --save-exact` + `overrides`, `cargo update --precise`, `requirements.txt ==`, and `go get` remediation commands pointing to the last clean OSI version.
- **Zero-Retention & Zero-Bloat:** Runs in-memory with zero external runtime dependencies and strict HMAC-SHA256 webhook verification.

---

## Pricing Tiers

### 1. Open Source (Free — $0/month)
- Unlimited **public** GitHub repositories
- Full `MITNC-1.0`, anti-AI rider, SSPL, BSL, Elastic, AGPL, and `NOASSERTION` detection
- PR Check Run status & Markdown summary
- Access to the Instant Web Scanner, CLI, and `action.yml`

### 2. Team ($49/month)
- Up to **25 private repositories**
- Inline PR Check Run line-level annotations on lockfiles
- Automatic **Auto-Pinning Remediation** PR comments & `overrides` patches
- Baseline lockfile silent-drift diffing on every PR
- Email support

### 3. Organization ($199/month)
- **Unlimited private repositories** across your entire GitHub Organization
- Enforced **Apache Category-X** & **GPLv3 §7** legal policy packs
- Audit-ready JSON & Markdown compliance reports
- Custom allowlists & priority engineering support

---

## Required GitHub App Permissions & Webhooks

### Repository Permissions
- **Checks:** `Read & write` (to publish Check Runs and inline lockfile annotations)
- **Contents:** `Read-only` (to read modified lockfiles and `LICENSE` files in PRs)
- **Pull requests:** `Read & write` (to post concise drift summary & auto-pinning patch comments)
- **Metadata:** `Read-only` (mandatory default)

### Subscribed Webhook Events
- `pull_request` (`opened`, `synchronize`, `reopened`)
- `marketplace_purchase` (`purchased`, `changed`, `cancelled`, `pending_change`)

### Webhook Configuration
- **Webhook URL:** `https://<your-deployed-domain>/webhooks/github`
- **Content type:** `application/json`
- **Signature Verification:** Strict HMAC-SHA256 (`X-Hub-Signature-256`) using timing-safe comparison against `GITHUB_WEBHOOK_SECRET`.

---

## Privacy & Security
- LicenseDrift CI only inspects lockfiles and license files in-memory during PR evaluation.
- Source code is never persisted to disk or used for model training.
