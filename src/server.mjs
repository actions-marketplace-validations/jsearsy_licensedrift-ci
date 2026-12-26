/**
 * LicenseDrift CI — Instant Web Scanner & GitHub App Webhook Server
 *
 * Zero-dependency Node.js 22 HTTP server exposing:
 *  - GET  /                 -> Instant Web Scanner UI (dark/light responsive)
 *  - GET  /health           -> Health check JSON
 *  - GET  /api/demos        -> Built-in MITNC-1.0 / Cargo / Python / Go demo fixtures
 *  - POST /api/scan         -> JSON lockfile & raw license-text scanner API
 *  - POST /webhooks/github  -> HMAC-SHA256 verified GitHub App webhook endpoint
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  scanLockfileContent,
  scanRawLicenseText,
  formatReportMarkdown,
  DEMO_FIXTURES,
} from './scanner.mjs';
import { processGitHubWebhook } from './github_webhook.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_INDEX_PATH = path.resolve(__dirname, '../public/index.html');
const MAX_BODY_BYTES = 5 * 1024 * 1024; // 5 MiB

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readRawBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        const err = new Error(`Payload exceeds maximum size of ${maxBytes} bytes.`);
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });

    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

export function createAppServer(options = {}) {
  const startedAt = Date.now();
  const webhookSecret = options.webhookSecret ?? process.env.GITHUB_WEBHOOK_SECRET ?? '';
  const maxBodyBytes = options.maxBodyBytes ?? MAX_BODY_BYTES;
  let cachedHtml = null;

  function loadIndexHtml() {
    if (!cachedHtml || process.env.NODE_ENV === 'development') {
      cachedHtml = fs.readFileSync(PUBLIC_INDEX_PATH, 'utf8');
    }
    return cachedHtml;
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // GET /health
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'licensedrift-ci',
          version: '1.0.0',
          uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
          webhookConfigured: Boolean(webhookSecret),
          timestamp: new Date().toISOString(),
        });
      }

      // GET /
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const html = loadIndexHtml();
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html),
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
        });
        res.end(html);
        return;
      }

      // GET /api/demos
      if (method === 'GET' && pathname === '/api/demos') {
        return sendJson(res, 200, {
          ok: true,
          demos: DEMO_FIXTURES,
        });
      }

      // POST /api/scan
      if (method === 'POST' && pathname === '/api/scan') {
        const rawBuf = await readRawBody(req, maxBodyBytes);
        let body;
        try {
          body = JSON.parse(rawBuf.toString('utf8'));
        } catch (err) {
          return sendJson(res, 400, {
            ok: false,
            error: 'INVALID_JSON',
            message: `Could not parse request JSON: ${err.message}`,
          });
        }

        if (!body || typeof body.content !== 'string' || !body.content.trim()) {
          return sendJson(res, 400, {
            ok: false,
            error: 'MISSING_CONTENT',
            message: 'Request body must include a non-empty "content" string.',
          });
        }

        let report;
        if (body.mode === 'license-text') {
          report = scanRawLicenseText(body.content, {
            name: body.name || 'pasted-license',
            license: body.license || '',
            filename: body.filename || 'LICENSE',
            policy: body.policy || 'default',
            projectLicense: body.projectLicense || '',
          });
        } else {
          report = await scanLockfileContent(body.content, {
            filename: body.filename || '',
            format: body.format || '',
            baselineContent: body.baselineContent || '',
            policy: body.policy || 'default',
            projectLicense: body.projectLicense || '',
            liveLookup: Boolean(body.liveLookup),
            fixtures: options.fixtures,
          });
        }

        return sendJson(res, 200, {
          ok: true,
          report,
          markdown: formatReportMarkdown(report),
        });
      }

      // POST /webhooks/github
      if (method === 'POST' && pathname === '/webhooks/github') {
        const rawBuf = await readRawBody(req, maxBodyBytes);
        const result = await processGitHubWebhook({
          headers: req.headers,
          rawBody: rawBuf,
          secret: webhookSecret,
          options: {
            policy: options.policy || 'default',
            liveLookup: Boolean(options.liveLookup),
            fixtures: options.fixtures,
            fetchPrFiles: options.fetchPrFiles,
          },
        });
        return sendJson(res, result.statusCode, result.body);
      }

      // 404 fallback
      return sendJson(res, 404, {
        ok: false,
        error: 'NOT_FOUND',
        message: `Route ${method} ${pathname} not found.`,
      });
    } catch (err) {
      const code = err.statusCode || (err.message?.startsWith('Invalid ') ? 400 : 500);
      return sendJson(res, code, {
        ok: false,
        error: code === 413 ? 'PAYLOAD_TOO_LARGE' : code === 400 ? 'BAD_REQUEST' : 'INTERNAL_ERROR',
        message: err.message || 'Unexpected server error.',
      });
    }
  });

  return server;
}

// Direct CLI execution: start listening on PORT (default 8080)
const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.HOST || '0.0.0.0';
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`[LicenseDrift CI] listening on http://${host}:${port}`);
  });

  const shutdown = (signal) => {
    console.log(`[LicenseDrift CI] received ${signal}, shutting down...`);
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}
