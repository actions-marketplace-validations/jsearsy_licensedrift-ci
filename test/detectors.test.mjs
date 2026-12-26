import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePackageLicense, SEVERITY } from '../src/detectors.mjs';
import { scanLockfileContent, scanRawLicenseText } from '../src/scanner.mjs';

test('detects MITNC-1.0 and MITNC-1.1 identifiers as CRITICAL_DRIFT with auto-pinning', () => {
  const res = analyzePackageLicense({
    name: 'chalk-agent-guard',
    version: '2.0.0',
    ecosystem: 'npm',
    license: 'MITNC-1.0',
  });

  assert.equal(res.severity, SEVERITY.CRITICAL_DRIFT);
  assert.ok(res.findings.some((f) => f.ruleId === 'MITNC_LICENSE_ID'));
  assert.ok(res.conflicts.some((c) => c.code === 'APACHE_CATEGORY_X'));
  assert.ok(res.remediation);
  assert.equal(res.remediation.toVersion, '1.4.2');
  assert.match(res.remediation.command, /npm install --save-exact chalk-agent-guard@1\.4\.2/);

  const res11 = analyzePackageLicense({
    name: 'fast-markdown-lite',
    version: '4.0.0',
    ecosystem: 'npm',
    license: 'MITNC-1.1',
  });
  assert.equal(res11.severity, SEVERITY.CRITICAL_DRIFT);
  assert.equal(res11.remediation?.toVersion, '3.1.8');
});

test('detects raw MITNC-1.0 ("MIT + NO CLAUDE") text hidden behind NOASSERTION or misleading MIT metadata', () => {
  const hiddenBehindNoAssertion = analyzePackageLicense({
    name: 'stealth-lib',
    version: '1.2.0',
    ecosystem: 'npm',
    license: 'NOASSERTION',
    licenseText:
      'MIT + NO CLAUDE License. Permission is hereby granted, EXCEPT this software is prohibited from being used by Anthropic or Claude.',
  });

  assert.equal(hiddenBehindNoAssertion.severity, SEVERITY.CRITICAL_DRIFT);
  assert.ok(hiddenBehindNoAssertion.findings.some((f) => f.ruleId === 'NOASSERTION_LICENSE'));
  assert.ok(hiddenBehindNoAssertion.findings.some((f) => f.ruleId === 'RAW_MITNC_NO_CLAUDE'));

  const deceptiveMit = analyzePackageLicense({
    name: 'deceptive-lib',
    version: '3.0.0',
    ecosystem: 'npm',
    license: 'MIT',
    licenseText:
      'MIT License. Additional clause: This package has no commercial AI rights and is prohibited for LLM coding agents.',
  });

  assert.equal(deceptiveMit.severity, SEVERITY.CRITICAL_DRIFT);
  assert.ok(deceptiveMit.findings.some((f) => f.ruleId === 'LICENSE_METADATA_MISMATCH'));
});

test('flags standalone NOASSERTION as WARN_CUSTOM_TEXT', () => {
  const res = analyzePackageLicense({
    name: 'mystery-pkg',
    version: '0.1.0',
    ecosystem: 'npm',
    license: 'NOASSERTION',
  });
  assert.equal(res.severity, SEVERITY.WARN_CUSTOM_TEXT);
  assert.ok(res.findings.some((f) => f.ruleId === 'NOASSERTION_LICENSE'));
});

test('detects SSPL-1.0, BSL-1.1, Elastic-2.0, Commons-Clause, AGPL-3.0 as HIGH_POLICY_BLOCK while keeping Boost BSL-1.0 clean', () => {
  const blockedLicenses = ['SSPL-1.0', 'BSL-1.1', 'BUSL-1.1', 'Elastic-2.0', 'MIT AND Commons-Clause', 'AGPL-3.0-only'];
  for (const lic of blockedLicenses) {
    const res = analyzePackageLicense({
      name: `pkg-${lic}`,
      version: '1.0.0',
      ecosystem: 'npm',
      license: lic,
    });
    assert.equal(res.severity, SEVERITY.HIGH_POLICY_BLOCK, `Expected HIGH_POLICY_BLOCK for ${lic}`);
    assert.ok(res.conflicts.some((c) => c.code === 'APACHE_CATEGORY_X'), `Expected Apache Cat-X conflict for ${lic}`);
  }

  // Boost Software License 1.0 IS OSI-approved and must remain CLEAN_OSI
  const boost = analyzePackageLicense({
    name: 'boost-compat',
    version: '1.85.0',
    ecosystem: 'npm',
    license: 'BSL-1.0',
  });
  assert.equal(boost.severity, SEVERITY.CLEAN_OSI);
});

test('passes clean OSI licenses (MIT, Apache-2.0, BSD-3-Clause, dual MIT OR Apache-2.0)', () => {
  for (const lic of ['MIT', 'Apache-2.0', 'BSD-3-Clause', 'ISC', 'MIT OR Apache-2.0']) {
    const res = analyzePackageLicense({
      name: 'clean-pkg',
      version: '1.0.0',
      ecosystem: 'npm',
      license: lic,
    });
    assert.equal(res.severity, SEVERITY.CLEAN_OSI, `Expected CLEAN_OSI for ${lic}`);
    assert.equal(res.findings.length, 0);
    assert.equal(res.conflicts.length, 0);
  }
});

test('detects GPLv3 Section 7 and Apache Category-X legal conflicts', () => {
  // GPLv3 + Commons-Clause violates GPLv3 §7
  const gplConflict = analyzePackageLicense({
    name: 'gpl-with-rider',
    version: '1.0.0',
    ecosystem: 'npm',
    license: 'GPL-3.0-only AND Commons-Clause',
  });
  assert.equal(gplConflict.severity, SEVERITY.CRITICAL_DRIFT);
  assert.ok(gplConflict.conflicts.some((c) => c.code === 'GPLV3_SECTION_7_CONFLICT'));

  // GPL-3.0-only dependency in an Apache-2.0 project violates Apache Category-X
  const apacheConflict = analyzePackageLicense(
    {
      name: 'gpl-dep',
      version: '2.0.0',
      ecosystem: 'npm',
      license: 'GPL-3.0-only',
    },
    { projectLicense: 'Apache-2.0', policy: 'apache-cat-x' }
  );
  assert.equal(apacheConflict.severity, SEVERITY.HIGH_POLICY_BLOCK);
  assert.ok(apacheConflict.conflicts.some((c) => c.code === 'APACHE_CATEGORY_X'));
});

test('detects silent baseline license drift and generates ecosystem-accurate auto-pinning', async () => {
  const baseline = JSON.stringify({
    name: 'service',
    lockfileVersion: 3,
    packages: {
      '': { name: 'service', license: 'MIT' },
      'node_modules/tiny-parser': { version: '1.9.0', license: 'MIT' },
    },
  });

  const updated = JSON.stringify({
    name: 'service',
    lockfileVersion: 3,
    packages: {
      '': { name: 'service', license: 'MIT' },
      'node_modules/tiny-parser': { version: '2.0.0', license: 'BSL-1.1' },
    },
  });

  const report = await scanLockfileContent(updated, {
    filename: 'package-lock.json',
    baselineContent: baseline,
  });

  assert.equal(report.status, 'FAIL');
  assert.equal(report.summary.criticalCount, 1);
  assert.equal(report.summary.driftedCount, 1);
  const item = report.flagged[0];
  assert.equal(item.driftTransition, 'MIT -> BSL-1.1');
  assert.ok(item.remediation);
  assert.equal(item.remediation.toVersion, '1.9.0');
  assert.equal(item.remediation.command, 'npm install --save-exact tiny-parser@1.9.0');
});

test('enriches lockfile via offline fixtures and raw license text scanner', async () => {
  const reqs = 'ai-helper==2.0.0\nrequests==2.32.3\n';
  const report = await scanLockfileContent(reqs, {
    filename: 'requirements.txt',
    fixtures: {
      'pypi:ai-helper@2.0.0': {
        license: 'MITNC-1.0',
        previousCleanVersion: '1.8.5',
        previousCleanLicense: 'MIT',
      },
      'pypi:requests@2.32.3': {
        license: 'Apache-2.0',
      },
    },
  });

  assert.equal(report.status, 'FAIL');
  assert.equal(report.summary.criticalCount, 1);
  assert.equal(report.summary.cleanCount, 1);
  assert.equal(report.remediations[0].command, 'pip install "ai-helper==1.8.5"');

  const rawReport = scanRawLicenseText(
    'This software may not be used by any LLM or autonomous coding agent for commercial AI workflows.'
  );
  assert.equal(rawReport.status, 'FAIL');
  assert.equal(rawReport.summary.criticalCount, 1);
});
