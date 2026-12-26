import test from 'node:test';
import assert from 'node:assert/strict';
import { createAppServer } from '../src/server.mjs';
import { signWebhookPayload } from '../src/github_webhook.mjs';
import { DEMO_FIXTURES } from '../src/scanner.mjs';

const WEBHOOK_SECRET = 'whsec_http_server_test_secret';

async function startTestServer() {
  const server = createAppServer({ webhookSecret: WEBHOOK_SECRET });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    server,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('HTTP server serves /health, /, /api/demos, /api/scan, and verified /webhooks/github', async () => {
  const { baseUrl, close } = await startTestServer();
  try {
    // 1. GET /health
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');
    assert.equal(healthJson.service, 'licensedrift-ci');
    assert.equal(healthJson.webhookConfigured, true);

    // 2. GET / (Instant Web Scanner HTML + Marketplace CTA)
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /LicenseDrift CI/);
    assert.match(html, /\$49/);
    assert.match(html, /\$199/);
    assert.match(html, /MITNC-1\.0/);

    // 3. GET /api/demos
    const demosRes = await fetch(`${baseUrl}/api/demos`);
    assert.equal(demosRes.status, 200);
    const demosJson = await demosRes.json();
    assert.ok(demosJson.demos['mitnc-npm']);

    // 4. POST /api/scan with MITNC-1.0 demo lockfile
    const scanRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: 'package-lock.json',
        content: DEMO_FIXTURES['mitnc-npm'].content,
      }),
    });
    assert.equal(scanRes.status, 200);
    const scanJson = await scanRes.json();
    assert.equal(scanJson.ok, true);
    assert.equal(scanJson.report.status, 'FAIL');
    assert.ok(scanJson.report.summary.criticalCount >= 2);
    assert.ok(scanJson.report.remediations.length >= 2);
    assert.match(scanJson.markdown, /## LicenseDrift CI Report/);

    // 5. POST /api/scan with raw license-text mode
    const rawRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode: 'license-text',
        content: 'MIT + NO CLAUDE License: prohibited for LLM and coding agents.',
      }),
    });
    assert.equal(rawRes.status, 200);
    const rawJson = await rawRes.json();
    assert.equal(rawJson.report.status, 'FAIL');
    assert.equal(rawJson.report.summary.criticalCount, 1);

    // 6. POST /api/scan invalid JSON -> 400
    const badRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid-json',
    });
    assert.equal(badRes.status, 400);

    // 7. POST /webhooks/github with invalid signature -> 401
    const prBody = JSON.stringify({
      action: 'opened',
      number: 7,
      repository: { full_name: 'acme/app' },
      pull_request: { number: 7, head: { sha: 'abc123' } },
      files: [{ filename: 'Cargo.lock', content: DEMO_FIXTURES['cargo-drift'].content }],
    });

    const badSigRes = await fetch(`${baseUrl}/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64),
      },
      body: prBody,
    });
    assert.equal(badSigRes.status, 401);

    // 8. POST /webhooks/github with valid HMAC-SHA256 signature -> 200 Check Run
    const goodSigRes = await fetch(`${baseUrl}/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signWebhookPayload(prBody, WEBHOOK_SECRET),
      },
      body: prBody,
    });
    assert.equal(goodSigRes.status, 200);
    const goodSigJson = await goodSigRes.json();
    assert.equal(goodSigJson.ok, true);
    assert.equal(goodSigJson.conclusion, 'failure');
    assert.ok(goodSigJson.checkRun.output.annotations.length >= 2);
  } finally {
    await close();
  }
});
