#!/usr/bin/env node
/**
 * LicenseDrift CI — Drop-In CLI for Local Dev & CI Pipelines
 *
 * Example:
 *   node bin/licensedrift.mjs --file package-lock.json --fail-on critical
 *   node bin/licensedrift.mjs --file Cargo.lock --format markdown --fail-on high
 *   node bin/licensedrift.mjs --demo mitnc-npm --format json
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  scanLockfileContent,
  scanRawLicenseText,
  shouldFail,
  formatReportText,
  formatReportMarkdown,
  DEMO_FIXTURES,
} from '../src/scanner.mjs';
import { SEVERITY } from '../src/detectors.mjs';

const HELP_TEXT = `LicenseDrift CI — Anti-AI OSS License-Drift & MITNC-1.0 Scanner

Usage:
  licensedrift --file <path> [options]
  licensedrift --demo <mitnc-npm|cargo-drift|python-bsl|go-mod> [options]

Options:
  -f, --file <path>            Lockfile or manifest path (package-lock.json, package.json, pnpm-lock.yaml, yarn.lock, uv.lock, Cargo.lock, requirements.txt, go.mod)
  -b, --baseline <path>        Optional baseline lockfile to detect silent license drift
      --format <type>          Output format: text | json | markdown (default: text)
      --fail-on <level>        Exit code 1 threshold: critical | high | warn | none (default: critical)
      --policy <name>          Policy pack: default | apache-cat-x | gplv3-strict (default: default)
      --project-license <spdx> Declare project license for conflict checks (e.g. Apache-2.0, GPL-3.0-only)
      --license-text           Scan --file as a raw LICENSE text file instead of a lockfile
      --lookup                 Enable live registry metadata lookup (deps.dev / npm / crates.io / PyPI)
      --github-annotations     Emit GitHub Actions ::error/::warning workflow commands
      --step-summary <path>    Write Markdown summary to file (e.g. $GITHUB_STEP_SUMMARY)
      --demo <key>             Run against a built-in demo fixture
  -h, --help                   Show this help message

Exit Codes:
  0  Passed policy gate
  1  Failed policy gate (--fail-on threshold breached)
  2  CLI argument, file I/O, or parse error
`;

async function main() {
  let parsed;
  try {
    parsed = parseArgs({
      options: {
        file: { type: 'string', short: 'f' },
        baseline: { type: 'string', short: 'b' },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'critical' },
        policy: { type: 'string', default: 'default' },
        'project-license': { type: 'string', default: '' },
        'license-text': { type: 'boolean', default: false },
        lookup: { type: 'boolean', default: false },
        'github-annotations': { type: 'boolean', default: false },
        'step-summary': { type: 'string', default: '' },
        demo: { type: 'string', default: '' },
        help: { type: 'boolean', short: 'h', default: false },
      },
      allowPositionals: true,
    });
  } catch (err) {
    console.error(`Error: ${err.message}\n`);
    console.error(HELP_TEXT);
    process.exit(2);
  }

  const opts = parsed.values;
  if (opts.help) {
    console.log(HELP_TEXT);
    process.exit(0);
  }

  const filePath = opts.file || parsed.positionals[0] || '';
  let content = '';
  let filename = '';
  let lockfileFormat = '';

  if (opts.demo) {
    const demo = DEMO_FIXTURES[opts.demo];
    if (!demo) {
      console.error(
        `Error: Unknown demo "${opts.demo}". Available demos: ${Object.keys(DEMO_FIXTURES).join(', ')}`
      );
      process.exit(2);
    }
    content = demo.content;
    filename = demo.filename;
    lockfileFormat = demo.format;
  } else if (filePath) {
    try {
      content = fs.readFileSync(path.resolve(filePath), 'utf8');
      filename = filePath;
    } catch (err) {
      console.error(`Error: Could not read file "${filePath}": ${err.message}`);
      process.exit(2);
    }
  } else {
    console.error('Error: Provide --file <path> or --demo <name>.\n');
    console.error(HELP_TEXT);
    process.exit(2);
  }

  let baselineContent = '';
  if (opts.baseline) {
    try {
      baselineContent = fs.readFileSync(path.resolve(opts.baseline), 'utf8');
    } catch (err) {
      console.error(`Error: Could not read baseline file "${opts.baseline}": ${err.message}`);
      process.exit(2);
    }
  }

  let report;
  try {
    if (opts['license-text']) {
      report = scanRawLicenseText(content, {
        filename: filename || 'LICENSE',
        policy: opts.policy,
        projectLicense: opts['project-license'],
      });
    } else {
      report = await scanLockfileContent(content, {
        filename,
        format: lockfileFormat,
        baselineContent,
        policy: opts.policy,
        projectLicense: opts['project-license'],
        liveLookup: opts.lookup,
      });
    }
  } catch (err) {
    console.error(`Scan failed: ${err.message}`);
    process.exit(2);
  }

  // Output formatted report
  const outFmt = (opts.format || 'text').toLowerCase();
  if (outFmt === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else if (outFmt === 'markdown' || outFmt === 'md') {
    console.log(formatReportMarkdown(report));
  } else {
    console.log(formatReportText(report));
  }

  // Emit GitHub Actions annotations if requested
  if (opts['github-annotations']) {
    for (const item of report.flagged) {
      const cmd =
        item.severity === SEVERITY.CRITICAL_DRIFT || item.severity === SEVERITY.HIGH_POLICY_BLOCK
          ? 'error'
          : 'warning';
      const file = item.sourceFile || report.filename;
      const line = item.line || 1;
      const top = item.findings[0]?.label || item.license;
      const fix = item.remediation ? ` | Auto-pin: ${item.remediation.command}` : '';
      console.log(
        `::${cmd} file=${file},line=${line},title=LicenseDrift ${item.severity}::${item.name}@${item.version} (${item.license}) - ${top}${fix}`
      );
    }
  }

  // Write GitHub Actions step summary if configured
  const summaryPath = opts['step-summary'] || (opts['github-annotations'] ? process.env.GITHUB_STEP_SUMMARY : '');
  if (summaryPath) {
    try {
      fs.appendFileSync(summaryPath, `${formatReportMarkdown(report)}\n`, 'utf8');
    } catch {
      // Non-fatal if summary path is unwritable
    }
  }

  if (shouldFail(report, opts['fail-on'])) {
    process.exit(1);
  }
  process.exit(0);
}

main();
