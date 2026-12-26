import test from 'node:test';
import assert from 'node:assert/strict';
import {
  signWebhookPayload,
  verifyWebhookSignature,
  processGitHubWebhook,
} from '../src/github_webhook.mjs';
import { DEMO_FIXTURES } from '../src/scanner.mjs';

const SECRET = 'whsec_test_licensedrift_secret_2027';

test('HMAC-SHA256 webhook signature verification accepts valid and rejects invalid/tampered/missing signatures', () => {
  const raw = JSON.stringify({ zen: 'Keep it logically awesome.' });
  const validSig = signWebhookPayload(raw, SECRET);

  assert.equal(verifyWebhookSignature(raw, validSig, SECRET).valid, true);
  assert.equal(verifyWebhookSignature(raw + ' ', validSig, SECRET).valid, false);
  assert.equal(verifyWebhookSignature(raw, 'sha256=' + '0'.repeat(64), SECRET).valid, false);
  assert.equal(verifyWebhookSignature(raw, 'sha1=deadbeef', SECRET).valid, false);
  assert.equal(verifyWebhookSignature(raw, '', SECRET).valid, false);
  assert.equal(verifyWebhookSignature(raw, validSig, '').valid, false);
});

test('pull_request webhook with MITNC-1.0 drift returns Check Run failure, line annotations, and auto-pin markdown', async () => {
  const payload = {
    action: 'opened',
    number: 42,
    repository: { full_name: 'acme/web-app', name: 'web-app', owner: { login: 'acme' } },
    pull_request: {
      number: 42,
      head: { sha: 'deadbeef1234567890' },
      base: { sha: 'cafebabe0987654321' },
    },
    files: [
      {
        filename: 'package-lock.json',
        content: DEMO_FIXTURES['mitnc-npm'].content,
      },
    ],
  };

  const rawBody = JSON.stringify(payload);
  const sig = signWebhookPayload(rawBody, SECRET);

  const res = await processGitHubWebhook({
    headers: {
      'x-github-event': 'pull_request',
      'x-github-delivery': 'delivery-001',
      'x-hub-signature-256': sig,
    },
    rawBody,
    secret: SECRET,
  });

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.ok, true);
  assert.equal(res.body.conclusion, 'failure');
  assert.equal(res.body.checkRun.head_sha, 'deadbeef1234567890');
  assert.equal(res.body.checkRun.conclusion, 'failure');
  assert.ok(res.body.checkRun.output.annotations.length >= 3);
  assert.equal(res.body.checkRun.output.annotations[0].annotation_level, 'failure');
  assert.ok(res.body.checkRun.output.annotations[0].start_line >= 1);
  assert.match(res.body.prCommentMarkdown, /Auto-Pinning Remediation Patch/);
  assert.match(res.body.prCommentMarkdown, /chalk-agent-guard@1\.4\.2/);
});

test('pull_request webhook with clean MIT lockfile succeeds with zero failure annotations', async () => {
  const cleanLock = JSON.stringify({
    name: 'clean-repo',
    lockfileVersion: 3,
    packages: {
      '': { name: 'clean-repo', license: 'MIT' },
      'node_modules/zod': { version: '3.24.1', license: 'MIT' },
    },
  });

  const rawBody = JSON.stringify({
    action: 'synchronize',
    number: 99,
    repository: { full_name: 'acme/clean-repo' },
    pull_request: { number: 99, head: { sha: '111122223333' } },
    files: [{ filename: 'package-lock.json', content: cleanLock }],
  });

  const res = await processGitHubWebhook({
    headers: {
      'x-github-event': 'pull_request',
      'x-hub-signature-256': signWebhookPayload(rawBody, SECRET),
    },
    rawBody,
    secret: SECRET,
  });

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.conclusion, 'success');
  assert.equal(res.body.checkRun.output.annotations.length, 0);
});

test('marketplace_purchase webhook maps Team ($49) and cancelled plans to entitlements', async () => {
  const purchasePayload = JSON.stringify({
    action: 'purchased',
    effective_date: '2026-12-26T00:00:00Z',
    marketplace_purchase: {
      account: { id: 101, login: 'acme-corp', type: 'Organization' },
      billing_cycle: 'monthly',
      unit_count: 1,
      on_free_trial: false,
      plan: { id: 2, name: 'Team', monthly_price_in_cents: 4900 },
    },
  });

  const res = await processGitHubWebhook({
    headers: {
      'x-github-event': 'marketplace_purchase',
      'x-hub-signature-256': signWebhookPayload(purchasePayload, SECRET),
    },
    rawBody: purchasePayload,
    secret: SECRET,
  });

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.subscription.accountLogin, 'acme-corp');
  assert.equal(res.body.subscription.entitlements.tier, 'team');
  assert.equal(res.body.subscription.entitlements.autoPinPrPatches, true);

  // Reject bad signature
  const rejected = await processGitHubWebhook({
    headers: {
      'x-github-event': 'marketplace_purchase',
      'x-hub-signature-256': 'sha256=' + 'f'.repeat(64),
    },
    rawBody: purchasePayload,
    secret: SECRET,
  });
  assert.equal(rejected.statusCode, 401);
  assert.equal(rejected.body.error, 'INVALID_WEBHOOK_SIGNATURE');
});
