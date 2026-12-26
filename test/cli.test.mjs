import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/licensedrift.mjs');

function runCli(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
  });
}

test('CLI exits 0 on clean MIT package-lock.json and 1 on MITNC-1.0 critical drift', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ld-cli-'));
  try {
    const cleanFile = path.join(tmpDir, 'package-lock.json');
    fs.writeFileSync(
      cleanFile,
      JSON.stringify({
        name: 'clean-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'clean-app', license: 'MIT' },
          'node_modules/undici': { version: '7.0.0', license: 'MIT' },
        },
      })
    );

    const cleanRun = runCli(['--file', cleanFile, '--fail-on', 'critical', '--format', 'json']);
    assert.equal(cleanRun.status, 0);
    const cleanJson = JSON.parse(cleanRun.stdout);
    assert.equal(cleanJson.status, 'PASS');
    assert.equal(cleanJson.summary.cleanCount, 1);

    const driftedFile = path.join(tmpDir, 'drifted-package-lock.json');
    fs.writeFileSync(
      driftedFile,
      JSON.stringify({
        name: 'drifted-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'drifted-app', license: 'MIT' },
          'node_modules/chalk-agent-guard': { version: '2.0.0', license: 'MITNC-1.0' },
        },
      })
    );

    const failRun = runCli(['--file', driftedFile, '--fail-on', 'critical', '--github-annotations']);
    assert.equal(failRun.status, 1);
    assert.match(failRun.stdout, /CRITICAL_DRIFT/);
    assert.match(failRun.stdout, /::error file=/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI respects --fail-on threshold (SSPL passes critical, fails high) and returns exit 2 on missing file', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ld-cli-thresh-'));
  try {
    const ssplFile = path.join(tmpDir, 'package-lock.json');
    fs.writeFileSync(
      ssplFile,
      JSON.stringify({
        name: 'sspl-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'sspl-app', license: 'MIT' },
          'node_modules/mongo-driver-sspl': { version: '5.0.0', license: 'SSPL-1.0' },
        },
      })
    );

    const passCrit = runCli(['--file', ssplFile, '--fail-on', 'critical']);
    assert.equal(passCrit.status, 0);

    const failHigh = runCli(['--file', ssplFile, '--fail-on', 'high', '--format', 'markdown']);
    assert.equal(failHigh.status, 1);
    assert.match(failHigh.stdout, /## LicenseDrift CI Report/);
    assert.match(failHigh.stdout, /HIGH_POLICY_BLOCK/);

    const missingRun = runCli(['--file', path.join(tmpDir, 'does-not-exist.json')]);
    assert.equal(missingRun.status, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
