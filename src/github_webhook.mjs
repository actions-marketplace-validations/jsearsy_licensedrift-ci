/**
 * LicenseDrift CI — GitHub Webhook Handler & PR Check Run Formatter
 *
 * Implements:
 *  - Timing-safe HMAC-SHA256 verification for X-Hub-Signature-256
 *  - pull_request event scanning with GitHub Check Run annotations + PR Markdown + auto-pinning patch
 *  - marketplace_purchase event normalization & entitlement mapping
 */

import crypto from 'node:crypto';
import { scanLockfileContent, formatReportMarkdown } from './scanner.mjs';
import { SEVERITY } from './detectors.mjs';

const SUPPORTED_LOCKFILE_PATTERNS = [
  /(?:^|\/)package-lock\.json$/i,
  /(?:^|\/)package\.json$/i,
  /(?:^|\/)pnpm-lock\.ya?ml$/i,
  /(?:^|\/)yarn\.lock$/i,
  /(?:^|\/)uv\.lock$/i,
  /(?:^|\/)Cargo\.lock$/i,
  /(?:^|\/)requirements(?:[-_.][a-z0-9]+)?\.txt$/i,
  /(?:^|\/)go\.mod$/i,
];

/**
 * Compute GitHub-compatible sha256=<hex> webhook signature.
 */
export function signWebhookPayload(rawBody, secret) {
  const buf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
  const digest = crypto.createHmac('sha256', String(secret)).update(buf).digest('hex');
  return `sha256=${digest}`;
}

/**
 * Timing-safe verification of GitHub X-Hub-Signature-256 header.
 */
export function verifyWebhookSignature(rawBody, signatureHeader, secret) {
  if (!secret || typeof secret !== 'string') {
    return { valid: false, reason: 'Webhook secret is not configured.' };
  }
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'Missing X-Hub-Signature-256 header.' };
  }
  if (!signatureHeader.startsWith('sha256=')) {
    return { valid: false, reason: 'Invalid signature prefix; expected sha256=.' };
  }

  const expected = signWebhookPayload(rawBody, secret);
  const expectedBuf = Buffer.from(expected, 'utf8');
  const receivedBuf = Buffer.from(signatureHeader.trim(), 'utf8');

  if (expectedBuf.length !== receivedBuf.length) {
    return { valid: false, reason: 'Signature length mismatch.' };
  }

  const ok = crypto.timingSafeEqual(expectedBuf, receivedBuf);
  return ok
    ? { valid: true, reason: 'Signature verified.' }
    : { valid: false, reason: 'HMAC-SHA256 signature mismatch.' };
}

/**
 * Check whether a file path is a supported lockfile/manifest.
 */
export function isSupportedLockfilePath(filePath) {
  return SUPPORTED_LOCKFILE_PATTERNS.some((rx) => rx.test(filePath || ''));
}

/**
 * Map LicenseDrift severity to GitHub Check Run annotation_level.
 */
function toAnnotationLevel(severity) {
  if (severity === SEVERITY.CRITICAL_DRIFT || severity === SEVERITY.HIGH_POLICY_BLOCK) {
    return 'failure';
  }
  if (severity === SEVERITY.WARN_CUSTOM_TEXT) {
    return 'warning';
  }
  return 'notice';
}

/**
 * Convert one or more scan reports into a GitHub Check Run payload + concise PR comment Markdown.
 */
export function formatPullRequestCheck(reports, context = {}) {
  const annotations = [];
  let totalPackages = 0;
  let totalCritical = 0;
  let totalHigh = 0;
  let totalWarn = 0;
  let totalClean = 0;
  const allRemediations = [];

  for (const report of reports) {
    totalPackages += report.summary.totalPackages;
    totalCritical += report.summary.criticalCount;
    totalHigh += report.summary.highCount;
    totalWarn += report.summary.warnCount;
    totalClean += report.summary.cleanCount;
    allRemediations.push(...report.remediations);

    for (const item of report.flagged) {
      const line = item.line || 1;
      const topFinding = item.findings[0];
      const conflictNote =
        item.conflicts.length > 0
          ? ` Conflicts: ${item.conflicts.map((c) => c.code).join(', ')}.`
          : '';
      const pinNote = item.remediation
        ? ` Auto-pin fix: ${item.remediation.command}`
        : '';

      annotations.push({
        path: item.sourceFile || report.filename,
        start_line: line,
        end_line: line,
        annotation_level: toAnnotationLevel(item.severity),
        title: `[${item.severity}] ${item.name}@${item.version} (${item.license})`,
        message: `${topFinding ? topFinding.explanation : 'License policy violation.'}${conflictNote}${pinNote}`,
      });
    }
  }

  const conclusion =
    totalCritical > 0 || totalHigh > 0
      ? 'failure'
      : totalWarn > 0
        ? 'neutral'
        : 'success';

  const title =
    conclusion === 'failure'
      ? `Blocked: ${totalCritical} critical drift & ${totalHigh} high policy violation(s)`
      : conclusion === 'neutral'
        ? `Review needed: ${totalWarn} custom/NOASSERTION license warning(s)`
        : `Clean: ${totalPackages} dependency license(s) verified OSI-approved`;

  const markdownSections =
    reports.length > 0
      ? reports.map((r) => formatReportMarkdown(r))
      : ['## LicenseDrift CI Report\n\n✅ No supported lockfile changes detected in this pull request.'];

  const prHeader = context.prNumber
    ? `<!-- licensedrift-ci:pr-${context.prNumber} -->\n`
    : '<!-- licensedrift-ci -->\n';

  const prCommentMarkdown = [
    prHeader,
    ...markdownSections,
    '',
    '---',
    '_Scanned by **LicenseDrift CI** — Anti-AI & `MITNC-1.0` License-Drift Guard for GitHub._',
  ].join('\n');

  const checkRun = {
    name: 'LicenseDrift CI',
    head_sha: context.headSha || null,
    status: 'completed',
    conclusion,
    output: {
      title,
      summary:
        reports.length === 0
          ? 'No lockfile changes detected.'
          : `Scanned ${reports.length} file(s) (${totalPackages} packages): ${totalCritical} critical drift, ${totalHigh} high policy block, ${totalWarn} custom/NOASSERTION warnings, ${totalClean} clean OSI.`,
      text: prCommentMarkdown,
      annotations: annotations.slice(0, 50), // GitHub Check Run API cap per request
    },
  };

  return {
    conclusion,
    checkRun,
    prCommentMarkdown,
    remediations: allRemediations,
    totals: {
      filesScanned: reports.length,
      totalPackages,
      totalCritical,
      totalHigh,
      totalWarn,
      totalClean,
    },
  };
}

/**
 * Map GitHub Marketplace purchase tier to LicenseDrift entitlements.
 */
function resolvePlanEntitlements(plan = {}) {
  const name = (plan.name || 'Free').toLowerCase();
  const monthlyCents = Number(plan.monthly_price_in_cents || 0);

  if (name.includes('org') || name.includes('enterprise') || monthlyCents >= 19900) {
    return {
      tier: 'org',
      maxPrivateRepos: 'unlimited',
      autoPinPrPatches: true,
      gplv3AndApacheCatXEnforcement: true,
      ssoAndAuditLogs: true,
    };
  }
  if (name.includes('team') || name.includes('pro') || monthlyCents >= 4900) {
    return {
      tier: 'team',
      maxPrivateRepos: 25,
      autoPinPrPatches: true,
      gplv3AndApacheCatXEnforcement: true,
      ssoAndAuditLogs: false,
    };
  }
  return {
    tier: 'free',
    maxPrivateRepos: 0,
    autoPinPrPatches: false,
    gplv3AndApacheCatXEnforcement: true,
    ssoAndAuditLogs: false,
  };
}

/**
 * Handle marketplace_purchase webhook events.
 */
export function handleMarketplacePurchase(payload) {
  const action = payload.action || 'unknown';
  const purchase = payload.marketplace_purchase || {};
  const account = purchase.account || {};
  const plan = purchase.plan || {};

  return {
    ok: true,
    event: 'marketplace_purchase',
    action,
    subscription: {
      accountId: account.id ?? null,
      accountLogin: account.login || 'unknown',
      accountType: account.type || 'User',
      billingCycle: purchase.billing_cycle || 'monthly',
      unitCount: purchase.unit_count ?? 1,
      onFreeTrial: Boolean(purchase.on_free_trial),
      freeTrialEndsOn: purchase.free_trial_ends_on || null,
      nextBillingDate: purchase.next_billing_date || null,
      effectiveDate: payload.effective_date || new Date().toISOString(),
      planId: plan.id ?? null,
      planName: plan.name || 'Free',
      monthlyPriceInCents: plan.monthly_price_in_cents ?? 0,
      entitlements:
        action === 'cancelled'
          ? resolvePlanEntitlements({ name: 'Free', monthly_price_in_cents: 0 })
          : resolvePlanEntitlements(plan),
    },
  };
}

/**
 * Handle pull_request webhook events.
 */
export async function handlePullRequestEvent(payload, options = {}) {
  const action = payload.action || '';
  const pr = payload.pull_request || {};
  const repo = payload.repository || {};

  const scannableActions = new Set(['opened', 'synchronize', 'reopened', 'edited']);
  if (!scannableActions.has(action)) {
    return {
      ok: true,
      event: 'pull_request',
      action,
      ignored: true,
      reason: `Action "${action}" does not require license-drift scanning.`,
    };
  }

  let files = Array.isArray(payload.files) ? payload.files : [];
  if (files.length === 0 && typeof options.fetchPrFiles === 'function') {
    files = await options.fetchPrFiles({
      owner: repo.owner?.login,
      repo: repo.name,
      pullNumber: pr.number || payload.number,
      headSha: pr.head?.sha,
      baseSha: pr.base?.sha,
    });
  }

  const lockfiles = files.filter(
    (f) => f && isSupportedLockfilePath(f.filename) && typeof f.content === 'string' && f.content.trim()
  );

  const reports = [];
  for (const lf of lockfiles) {
    const report = await scanLockfileContent(lf.content, {
      filename: lf.filename,
      format: lf.format,
      baselineContent: lf.baselineContent,
      policy: options.policy || 'default',
      projectLicense: options.projectLicense,
      liveLookup: Boolean(options.liveLookup),
      fixtures: options.fixtures,
    });
    reports.push(report);
  }

  const formatted = formatPullRequestCheck(reports, {
    repo: repo.full_name || '',
    prNumber: pr.number || payload.number || null,
    headSha: pr.head?.sha || null,
  });

  return {
    ok: true,
    event: 'pull_request',
    action,
    repository: repo.full_name || '',
    pullNumber: pr.number || payload.number || null,
    ...formatted,
    reports,
  };
}

/**
 * Unified GitHub webhook dispatcher with mandatory HMAC-SHA256 verification.
 */
export async function processGitHubWebhook({ headers = {}, rawBody, secret, options = {} }) {
  // Normalize headers to lowercase
  const norm = {};
  for (const [k, v] of Object.entries(headers)) {
    norm[k.toLowerCase()] = Array.isArray(v) ? v[0] : v;
  }

  const sigCheck = verifyWebhookSignature(rawBody, norm['x-hub-signature-256'], secret);
  if (!sigCheck.valid) {
    return {
      statusCode: 401,
      body: {
        ok: false,
        error: 'INVALID_WEBHOOK_SIGNATURE',
        message: sigCheck.reason,
      },
    };
  }

  let payload;
  try {
    const text = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody);
    payload = JSON.parse(text);
  } catch (err) {
    return {
      statusCode: 400,
      body: {
        ok: false,
        error: 'INVALID_JSON_PAYLOAD',
        message: err.message,
      },
    };
  }

  const event = (norm['x-github-event'] || 'unknown').toLowerCase();
  const deliveryId = norm['x-github-delivery'] || null;

  if (event === 'ping') {
    return {
      statusCode: 200,
      body: {
        ok: true,
        event: 'ping',
        deliveryId,
        zen: payload.zen || 'Keep it logically awesome.',
      },
    };
  }

  if (event === 'pull_request') {
    const result = await handlePullRequestEvent(payload, options);
    return {
      statusCode: 200,
      body: {
        deliveryId,
        ...result,
      },
    };
  }

  if (event === 'marketplace_purchase') {
    const result = handleMarketplacePurchase(payload);
    return {
      statusCode: 200,
      body: {
        deliveryId,
        ...result,
      },
    };
  }

  return {
    statusCode: 200,
    body: {
      ok: true,
      event,
      deliveryId,
      ignored: true,
      message: `Event "${event}" acknowledged with no action required.`,
    },
  };
}
