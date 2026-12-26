/**
 * LicenseDrift CI — Core License-Drift & Anti-AI Clause Detection Engine
 *
 * Zero-dependency ESM module for fingerprinting SPDX identifiers and raw license
 * text against MITNC-1.0/1.1 ("MIT + NO CLAUDE"), anti-AI/LLM coding-agent riders,
 * SSPL/BSL/Elastic/Commons-Clause/AGPL, NOASSERTION, GPLv3 §7 & Apache Category-X
 * conflicts, and generating concrete auto-pinning remediations.
 */

export const SEVERITY = Object.freeze({
  CRITICAL_DRIFT: 'CRITICAL_DRIFT',
  HIGH_POLICY_BLOCK: 'HIGH_POLICY_BLOCK',
  WARN_CUSTOM_TEXT: 'WARN_CUSTOM_TEXT',
  CLEAN_OSI: 'CLEAN_OSI',
});

export const SEVERITY_RANK = Object.freeze({
  CRITICAL_DRIFT: 3,
  HIGH_POLICY_BLOCK: 2,
  WARN_CUSTOM_TEXT: 1,
  CLEAN_OSI: 0,
});

/**
 * Standard OSI-approved SPDX identifiers (normalized uppercase).
 * Note: BSL-1.0 is Boost Software License 1.0 (OSI-approved), NOT Business Source License (BUSL-1.1 / BSL-1.1).
 */
export const CLEAN_OSI_LICENSES = new Set([
  'MIT',
  'MIT-0',
  'APACHE-2.0',
  'BSD-2-CLAUSE',
  'BSD-3-CLAUSE',
  'BSD-3-CLAUSE-CLEAR',
  'ISC',
  '0BSD',
  'ZLIB',
  'UNLICENSE',
  'CC0-1.0',
  'BSL-1.0',
  'BLUEOAK-1.0.0',
  'MPL-2.0',
  'EPL-1.0',
  'EPL-2.0',
  'CDDL-1.0',
  'ARTISTIC-2.0',
  'PYTHON-2.0',
  'POSTGRESQL',
  'ISC',
  'NCSA',
  'UPL-1.0',
  'LGPL-2.1',
  'LGPL-2.1-ONLY',
  'LGPL-2.1-OR-LATER',
  'LGPL-3.0',
  'LGPL-3.0-ONLY',
  'LGPL-3.0-OR-LATER',
  'GPL-2.0',
  'GPL-2.0-ONLY',
  'GPL-2.0-OR-LATER',
  'GPL-3.0',
  'GPL-3.0-ONLY',
  'GPL-3.0-OR-LATER',
  'WTFPL',
  'CC-BY-4.0',
  'CC-BY-3.0',
]);

/**
 * Built-in deterministic advisory catalog of known or illustrative license-drift
 * events so offline scans and auto-pinning remediation work out of the box even
 * without network metadata. Callers can also inject custom history/baselines.
 */
export const KNOWN_DRIFT_ADVISORIES = Object.freeze({
  'npm:redis': {
    cleanVersion: '4.6.13',
    cleanLicense: 'MIT',
    note: 'Redis core/ecosystem SSPL/RSALv2 transition reference.',
  },
  'npm:chalk-agent-guard': {
    cleanVersion: '1.4.2',
    cleanLicense: 'MIT',
    driftedFrom: 'MIT',
    driftedTo: 'MITNC-1.0',
    note: 'Added MITNC-1.0 ("MIT + NO CLAUDE") anti-AI coding agent rider in 2.0.0.',
  },
  'npm:fast-markdown-lite': {
    cleanVersion: '3.1.8',
    cleanLicense: 'MIT',
    driftedFrom: 'MIT',
    driftedTo: 'MITNC-1.1',
    note: 'Relicensed from MIT to MITNC-1.1 prohibiting LLM/coding-agent usage.',
  },
  'npm:elastic-client-compat': {
    cleanVersion: '7.10.0',
    cleanLicense: 'Apache-2.0',
    driftedFrom: 'Apache-2.0',
    driftedTo: 'Elastic-2.0',
    note: 'Relicensed from Apache-2.0 to Elastic-2.0 / SSPL-1.0.',
  },
  'cargo:serde-ai-shield': {
    cleanVersion: '0.9.4',
    cleanLicense: 'MIT OR Apache-2.0',
    driftedFrom: 'MIT OR Apache-2.0',
    driftedTo: 'MITNC-1.0',
    note: 'Added anti-AI training & agent restriction rider in 1.0.0.',
  },
  'pypi:promptparse': {
    cleanVersion: '0.4.1',
    cleanLicense: 'Apache-2.0',
    driftedFrom: 'Apache-2.0',
    driftedTo: 'BSL-1.1',
    note: 'Switched from Apache-2.0 to BSL-1.1 in 0.5.0.',
  },
  'go:github.com/hashicorp/vault': {
    cleanVersion: 'v1.14.1',
    cleanLicense: 'MPL-2.0',
    driftedFrom: 'MPL-2.0',
    driftedTo: 'BSL-1.1',
    note: 'HashiCorp switched from MPL-2.0 to BUSL-1.1.',
  },
});

/**
 * Identifier-level fingerprint rules.
 */
const IDENTIFIER_RULES = [
  {
    id: 'MITNC_LICENSE_ID',
    label: 'MITNC-1.0 / MITNC-1.1 ("MIT + NO CLAUDE" Anti-AI Rider)',
    severity: SEVERITY.CRITICAL_DRIFT,
    category: 'anti-ai',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\b(MITNC(?:[-_.]?1(?:\.[01])?)?|MIT[-_+ ]?NO[-_ ]?CLAUDE|LICENSEREF[-_.]?MITNC(?:[-_.]?\d+(?:\.\d+)?)?)\b/i,
    explanation:
      'MITNC ("MIT + NO CLAUDE") appends a non-OSI field-of-use and AI/agent prohibition onto MIT, violating OSD #6, Apache Category X, and GPLv3 §7.',
  },
  {
    id: 'ANTI_AI_IDENTIFIER',
    label: 'Anti-AI / Non-AI Custom License Identifier',
    severity: SEVERITY.CRITICAL_DRIFT,
    category: 'anti-ai',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\b(NO[-_ ]?AI|ANTI[-_ ]?AI|NO[-_ ]?LLM|NO[-_ ]?AGENT|RAIL[-_ ]?M|OPENRAIL|AI[-_ ]?RESTRICTED)\b/i,
    explanation:
      'Identifier signals AI/LLM/agent usage or training restrictions incompatible with OSI open source definitions.',
  },
  {
    id: 'SSPL_1_0',
    label: 'Server Side Public License (SSPL-1.0)',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\bSSPL(?:[-_ ]?1(?:\.0)?)?\b/i,
    explanation:
      'SSPL-1.0 is not OSI-approved and is classified as Apache Category X due to sweeping service-side source disclosure requirements.',
  },
  {
    id: 'BSL_1_1',
    label: 'Business Source License (BSL-1.1 / BUSL-1.1)',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\b(BUSL(?:[-_ ]?1(?:\.1)?)?|BSL[-_ ]?1\.1)\b/i,
    explanation:
      'Business Source License 1.1 restricts production/commercial use until a future change date and is not OSI-approved.',
  },
  {
    id: 'ELASTIC_2_0',
    label: 'Elastic License 2.0 (Elastic-2.0)',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\b(ELASTIC[-_ ]?2(?:\.0)?|ELV2)\b/i,
    explanation:
      'Elastic-2.0 is a non-OSI source-available license prohibiting managed service offerings and circumvention of license keys.',
  },
  {
    id: 'COMMONS_CLAUSE',
    label: 'Commons Clause Restriction',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\bCOMMONS[-_ ]?CLAUSE(?:[-_ ]?1(?:\.0)?)?\b/i,
    explanation:
      'Commons Clause strips commercial sale rights from an underlying OSS license, creating a non-OSI, Apache Category-X, and GPLv3 §7 conflict.',
  },
  {
    id: 'AGPL_3_0',
    label: 'GNU Affero General Public License v3 (AGPL-3.0)',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'network-copyleft',
    apacheCategoryX: true,
    gplv3Section7Conflict: false,
    pattern: /\bAGPL[-_ ]?[13](?:\.0)?(?:[-_ ]?(?:ONLY|OR[-_ ]?LATER))?\b/i,
    explanation:
      'AGPL triggers network-interaction copyleft source disclosure and is disallowed under Apache Category X and most proprietary SaaS policies.',
  },
  {
    id: 'FAIR_OR_POLYFORM_SOURCE',
    label: 'Non-OSI Source-Available / Noncommercial License (FSL / PolyForm / RSALv2)',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /\b(FSL[-_ ]?1(?:\.1)?(?:[-_ ]?(?:MIT|APACHE[-_ ]?2\.0))?|RSALV?2|POLYFORM[-_ ]?(?:NONCOMMERCIAL|STRICT|SMALL[-_ ]?BUSINESS)(?:[-_ ]?1\.0\.0)?)\b/i,
    explanation:
      'Source-available or noncommercial license restricting competitive or commercial use.',
  },
  {
    id: 'JSON_EVIL_CLAUSE',
    label: 'JSON License ("Good, not Evil" Field-of-Use Clause)',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'field-of-use',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /^JSON$/i,
    explanation:
      'The JSON license includes the non-OSI "Good, not Evil" restriction and is explicitly listed in Apache Category X.',
  },
];

/**
 * Raw license text / notice fingerprint rules.
 * Catches hidden riders even when package metadata claims "MIT", "CUSTOM", or "NOASSERTION".
 */
const RAW_TEXT_RULES = [
  {
    id: 'RAW_MITNC_NO_CLAUDE',
    label: 'MITNC / "MIT + NO CLAUDE" Anti-AI Clause in License Text',
    severity: SEVERITY.CRITICAL_DRIFT,
    category: 'anti-ai',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /(MITNC[-_ ]?1\.[01]|MIT\s*\+\s*NO\s*CLAUDE|NO\s+CLAUDE\s+LICENSE|prohibited\s+from\s+(?:being\s+)?used\s+by\s+(?:Anthropic|Claude)|not\s+be\s+used\s+by\s+(?:Anthropic|Claude))/i,
    explanation:
      'Detected MITNC ("MIT + NO CLAUDE") anti-AI clause embedded directly in license text.',
  },
  {
    id: 'RAW_ANTI_AI_CODING_AGENT',
    label: 'Prohibition on LLMs, AI Training, or Coding Agents',
    severity: SEVERITY.CRITICAL_DRIFT,
    category: 'anti-ai',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /(?:prohibit(?:ed|s)?|forbid(?:den|s)?|not\s+(?:permitted|licensed|authorized|allowed)|may\s+not\s+be\s+used|restricted\s+from|no\s+commercial\s+AI)[^.\n]{0,120}(?:LLM|large\s+language\s+model|coding\s+agent|autonomous\s+(?:coding\s+)?agent|AI\s+(?:training|model|agent|coding|assistant)|generative\s+AI|machine\s+learning\s+training|Copilot|Claude|Cursor|Devin)/i,
    explanation:
      'Raw license text prohibits LLM training, commercial AI, or AI coding agent usage — a non-OSI field-of-use rider.',
  },
  {
    id: 'RAW_ANTI_AI_REVERSE_PHRASING',
    label: 'AI / LLM Commercial Restriction Rider',
    severity: SEVERITY.CRITICAL_DRIFT,
    category: 'anti-ai',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /(?:no\s+commercial\s+AI|no\s+AI\s+training|anti[- ]AI\s+(?:clause|rider|license)|prohibited\s+for\s+(?:LLM|AI|coding\s+agents?)|excluding\s+(?:AI|LLM)\s+(?:training|agents?))/i,
    explanation:
      'Raw license text contains an explicit anti-AI or LLM/coding-agent exclusion clause.',
  },
  {
    id: 'RAW_SSPL_TEXT',
    label: 'SSPL-1.0 Clause Detected in License Text',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /Server\s+Side\s+Public\s+License|make\s+the\s+Service\s+Source\s+Code\s+publicly\s+available/i,
    explanation: 'Raw license text matches Server Side Public License (SSPL) section 13 obligations.',
  },
  {
    id: 'RAW_BSL_TEXT',
    label: 'Business Source License (BSL) Clause Detected in License Text',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /Business\s+Source\s+License\s+1\.1|Additional\s+Use\s+Grant\s*:|Change\s+Date\s*:/i,
    explanation: 'Raw license text matches Business Source License 1.1 terms.',
  },
  {
    id: 'RAW_COMMONS_CLAUSE_TEXT',
    label: 'Commons Clause Rider Detected in License Text',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /Commons\s+Clause\s+License\s+Condition|does\s+not\s+include\s+the\s+right\s+to\s+Sell\s+the\s+Software/i,
    explanation: 'Raw license text appends the Commons Clause commercial sale prohibition.',
  },
  {
    id: 'RAW_ELASTIC_2_TEXT',
    label: 'Elastic License 2.0 Clause Detected in License Text',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'source-available',
    apacheCategoryX: true,
    gplv3Section7Conflict: true,
    pattern: /Elastic\s+License\s+2\.0|provide\s+the\s+software\s+to\s+third\s+parties\s+as\s+a\s+hosted\s+or\s+managed\s+service/i,
    explanation: 'Raw license text matches Elastic License 2.0 managed-service restrictions.',
  },
  {
    id: 'RAW_AGPL_3_TEXT',
    label: 'AGPL-3.0 Network Copyleft Clause Detected in License Text',
    severity: SEVERITY.HIGH_POLICY_BLOCK,
    category: 'network-copyleft',
    apacheCategoryX: true,
    gplv3Section7Conflict: false,
    pattern: /GNU\s+AFFERO\s+GENERAL\s+PUBLIC\s+LICENSE|Remote\s+Network\s+Interaction;\s*Use\s+with\s+the\s+GNU\s+General\s+Public\s+License/i,
    explanation: 'Raw license text matches GNU AGPL v3 network copyleft terms.',
  },
  {
    id: 'RAW_CUSTOM_RESTRICTIVE_TEXT',
    label: 'Custom Non-Standard Restrictive Clause',
    severity: SEVERITY.WARN_CUSTOM_TEXT,
    category: 'custom-text',
    apacheCategoryX: false,
    gplv3Section7Conflict: false,
    pattern: /(?:non[- ]commercial\s+use\s+only|commercial\s+license\s+required|for\s+Good,\s+not\s+Evil|all\s+rights\s+reserved\s+except\s+as\s+expressly)/i,
    explanation: 'Raw license text contains custom commercial or field-of-use restrictions requiring legal review.',
  },
];

/**
 * Splits a compound SPDX license expression into atomic tokens and operator info.
 * Example: "(MIT AND Commons-Clause)" -> { tokens: ["MIT", "Commons-Clause"], hasAnd: true, hasOr: false }
 */
export function parseSpdxExpression(expr) {
  if (!expr || typeof expr !== 'string') {
    return { raw: '', tokens: [], hasAnd: false, hasOr: false };
  }
  const raw = expr.trim();
  const hasAnd = /\bAND\b/i.test(raw);
  const hasOr = /\bOR\b/i.test(raw);

  // Strip parens and WITH exceptions for token inspection, keeping WITH clause too
  const stripped = raw.replace(/[()]/g, ' ');
  const parts = stripped
    .split(/\s+(?:AND|OR|WITH)\s+|\/|,/i)
    .map((p) => p.trim())
    .filter(Boolean);

  return { raw, tokens: parts, hasAnd, hasOr };
}

function isGpl3(str) {
  return /\bA?GPL[-_ ]?3(?:\.0)?(?:[-_ ]?(?:ONLY|OR[-_ ]?LATER))?\b/i.test(str || '');
}

function isGplFamily(str) {
  return /\bA?GPL[-_ ]?[123](?:\.0)?(?:[-_ ]?(?:ONLY|OR[-_ ]?LATER))?\b/i.test(str || '');
}

function isApache2(str) {
  return /\bAPACHE[-_ ]?2(?:\.0)?\b/i.test(str || '');
}

function isCleanOsiIdentifier(token) {
  if (!token) return false;
  const upper = token.trim().toUpperCase().replace(/\s+/g, '-');
  if (CLEAN_OSI_LICENSES.has(upper)) return true;
  // Common npm aliases like "Apache 2.0", "BSD", "MIT*"
  if (/^(MIT|ISC|APACHE-?2\.0|BSD-?[23]-?CLAUSE)$/.test(upper)) return true;
  return false;
}

/**
 * Promote severity to the higher of two severity levels.
 */
function maxSeverity(a, b) {
  return (SEVERITY_RANK[a] ?? 0) >= (SEVERITY_RANK[b] ?? 0) ? a : b;
}

/**
 * Build concrete auto-pinning remediation instructions for a package.
 */
export function buildAutoPinRemediation(pkg, cleanVersion, cleanLicense, reason = '') {
  if (!cleanVersion) {
    return null;
  }
  const ecosystem = (pkg.ecosystem || 'npm').toLowerCase();
  const name = pkg.name;

  let command = '';
  let patchSnippet = '';
  let targetFile = pkg.sourceFile || '';

  switch (ecosystem) {
    case 'npm':
      command = `npm install --save-exact ${name}@${cleanVersion}`;
      patchSnippet = JSON.stringify(
        {
          overrides: {
            [name]: cleanVersion,
          },
        },
        null,
        2
      );
      targetFile = targetFile || 'package.json';
      break;
    case 'cargo':
      command = `cargo update -p ${name} --precise ${cleanVersion}`;
      patchSnippet = `[dependencies]\n${name} = "=${cleanVersion}"`;
      targetFile = targetFile || 'Cargo.toml';
      break;
    case 'pypi':
      command = `pip install "${name}==${cleanVersion}"`;
      patchSnippet = `${name}==${cleanVersion}`;
      targetFile = targetFile || 'requirements.txt';
      break;
    case 'go': {
      const goVer = cleanVersion.startsWith('v') ? cleanVersion : `v${cleanVersion}`;
      command = `go get ${name}@${goVer} && go mod tidy`;
      patchSnippet = `replace ${name} => ${name} ${goVer}`;
      targetFile = targetFile || 'go.mod';
      break;
    }
    default:
      command = `Pin ${name} to ${cleanVersion}`;
      patchSnippet = `${name}@${cleanVersion}`;
  }

  return {
    action: 'PIN_TO_CLEAN_VERSION',
    package: name,
    ecosystem,
    fromVersion: pkg.version || 'unknown',
    toVersion: cleanVersion,
    cleanLicense: cleanLicense || 'OSI-approved',
    targetFile,
    command,
    patchSnippet,
    reason: reason || `Revert ${name} from ${pkg.version} to last known clean version ${cleanVersion} (${cleanLicense || 'OSI'}).`,
  };
}

/**
 * Resolve the latest clean prior version from explicit metadata, baseline, or advisory catalog.
 */
export function findCleanPriorVersion(pkg, options = {}) {
  // 1. Direct caller-provided cleanVersion / previousCleanVersion
  if (pkg.previousCleanVersion) {
    return {
      version: pkg.previousCleanVersion,
      license: pkg.previousCleanLicense || pkg.previousLicense || 'MIT',
      source: 'metadata',
    };
  }

  // 2. Baseline lockfile entry (if baseline was OSI-clean)
  if (pkg.baselineVersion && pkg.baselineLicense && isLicenseExpressionCleanOsi(pkg.baselineLicense)) {
    return {
      version: pkg.baselineVersion,
      license: pkg.baselineLicense,
      source: 'baseline',
    };
  }

  // 3. Version history array [{ version, license }] ordered oldest->newest or newest->oldest
  if (Array.isArray(pkg.versionHistory) && pkg.versionHistory.length > 0) {
    const cleanCandidates = pkg.versionHistory.filter(
      (entry) =>
        entry &&
        entry.version &&
        entry.version !== pkg.version &&
        entry.license &&
        isLicenseExpressionCleanOsi(entry.license) &&
        (!entry.licenseText || fingerprintRawText(entry.licenseText).length === 0)
    );
    if (cleanCandidates.length > 0) {
      // Pick the highest/latest clean version from the list
      const chosen = cleanCandidates[cleanCandidates.length - 1];
      return {
        version: chosen.version,
        license: chosen.license,
        source: 'registry-history',
      };
    }
  }

  // 4. Built-in advisory catalog
  const key = `${(pkg.ecosystem || 'npm').toLowerCase()}:${pkg.name}`;
  const advisory = options.advisories?.[key] || KNOWN_DRIFT_ADVISORIES[key];
  if (advisory && advisory.cleanVersion && advisory.cleanVersion !== pkg.version) {
    return {
      version: advisory.cleanVersion,
      license: advisory.cleanLicense,
      source: 'advisory-catalog',
    };
  }

  return null;
}

/**
 * Fingerprint raw license text and return all matched rules.
 */
export function fingerprintRawText(rawText) {
  if (!rawText || typeof rawText !== 'string') return [];
  const matches = [];
  for (const rule of RAW_TEXT_RULES) {
    const match = rawText.match(rule.pattern);
    if (match) {
      matches.push({
        ruleId: rule.id,
        label: rule.label,
        severity: rule.severity,
        category: rule.category,
        apacheCategoryX: rule.apacheCategoryX,
        gplv3Section7Conflict: rule.gplv3Section7Conflict,
        explanation: rule.explanation,
        matchedExcerpt: match[0].slice(0, 140),
        source: 'raw-text',
      });
    }
  }
  return matches;
}

/**
 * Check if an SPDX expression consists solely of clean OSI licenses (for OR: at least one clean OSI;
 * for AND: all clean OSI; single token: clean OSI).
 */
export function isLicenseExpressionCleanOsi(licenseExpr) {
  if (!licenseExpr || typeof licenseExpr !== 'string') return false;
  const trimmed = licenseExpr.trim();
  if (!trimmed) return false;
  // Quick reject if any disallowed identifier rule matches when not an OR-choice with a clean license
  const { tokens, hasOr, hasAnd } = parseSpdxExpression(trimmed);
  if (tokens.length === 0) return false;

  // Reject NOASSERTION / SEE LICENSE IN / UNLICENSED
  if (/^(NOASSERTION|NONE|UNKNOWN|UNLICENSED|CUSTOM|SEE LICENSE IN .+)$/i.test(trimmed)) {
    return false;
  }

  if (hasOr && !hasAnd) {
    return tokens.some((t) => isCleanOsiIdentifier(t));
  }
  return tokens.every((t) => isCleanOsiIdentifier(t));
}

/**
 * Analyze a single package's license identifier, optional raw license text, and optional
 * baseline/history for license drift, anti-AI clauses, GPLv3 §7, and Apache Category-X conflicts.
 */
export function analyzePackageLicense(pkg, options = {}) {
  const licenseId = (pkg.license || '').trim();
  const rawText = (pkg.licenseText || '').trim();
  const projectLicense = (options.projectLicense || '').trim();
  const policy = options.policy || 'default'; // 'default' | 'apache-cat-x' | 'gplv3-strict'

  const findings = [];
  const conflicts = [];
  let severity = SEVERITY.CLEAN_OSI;

  const spdx = parseSpdxExpression(licenseId);

  // Step 1: Check explicit NOASSERTION / missing / SEE LICENSE IN / UNLICENSED
  if (!licenseId) {
    if (!rawText) {
      findings.push({
        ruleId: 'MISSING_LICENSE',
        label: 'Missing / Unspecified License Metadata',
        severity: SEVERITY.WARN_CUSTOM_TEXT,
        category: 'missing',
        explanation: 'Package has no declared license identifier in lockfile/metadata; inspect LICENSE file or enable registry lookup.',
        source: 'identifier',
      });
      severity = maxSeverity(severity, SEVERITY.WARN_CUSTOM_TEXT);
    }
  } else if (/^NOASSERTION$/i.test(licenseId)) {
    findings.push({
      ruleId: 'NOASSERTION_LICENSE',
      label: 'NOASSERTION (Unrecognized / Custom License Text)',
      severity: SEVERITY.WARN_CUSTOM_TEXT,
      category: 'noassertion',
      explanation:
        'GitHub/SPDX returned NOASSERTION, frequently caused by non-standard riders (e.g., MITNC-1.0 / anti-AI clauses) appended to standard templates.',
      source: 'identifier',
    });
    severity = maxSeverity(severity, SEVERITY.WARN_CUSTOM_TEXT);
  } else if (/^(SEE LICENSE IN .+|UNLICENSED|CUSTOM|PROPRIETARY|LICENSEREF-.+)$/i.test(licenseId)) {
    // Check if LicenseRef itself triggers an identifier rule first (like LicenseRef-MITNC-1.0)
    const isSpecificRef = IDENTIFIER_RULES.some((r) => r.pattern.test(licenseId));
    if (!isSpecificRef) {
      findings.push({
        ruleId: 'CUSTOM_LICENSE_REF',
        label: `Custom License Reference (${licenseId})`,
        severity: SEVERITY.WARN_CUSTOM_TEXT,
        category: 'custom-text',
        explanation: 'Package points to a custom or non-standard license reference requiring raw-text inspection.',
        source: 'identifier',
      });
      severity = maxSeverity(severity, SEVERITY.WARN_CUSTOM_TEXT);
    }
  }

  // Step 2: Check identifier fingerprint rules
  // If dual-licensed with OR (and no AND) and at least one branch is clean permissive OSI,
  // e.g. "MIT OR Apache-2.0" or "MIT OR AGPL-3.0", the consumer can choose the clean branch
  // UNLESS an anti-AI rider is attached (which always flags) or AND combines them.
  const canElectCleanOrBranch =
    spdx.hasOr &&
    !spdx.hasAnd &&
    spdx.tokens.some((t) => isCleanOsiIdentifier(t) && !isGplFamily(t));

  if (licenseId) {
    for (const rule of IDENTIFIER_RULES) {
      if (rule.pattern.test(licenseId)) {
        if (canElectCleanOrBranch && rule.category !== 'anti-ai') {
          continue;
        }
        findings.push({
          ruleId: rule.id,
          label: rule.label,
          severity: rule.severity,
          category: rule.category,
          apacheCategoryX: rule.apacheCategoryX,
          gplv3Section7Conflict: rule.gplv3Section7Conflict,
          explanation: rule.explanation,
          matchedExcerpt: licenseId,
          source: 'identifier',
        });
        severity = maxSeverity(severity, rule.severity);
      }
    }

    // Check if any token in an unknown expression is non-OSI and wasn't matched above
    if (
      findings.length === 0 &&
      !isLicenseExpressionCleanOsi(licenseId)
    ) {
      findings.push({
        ruleId: 'UNKNOWN_NON_OSI_IDENTIFIER',
        label: `Unrecognized License Identifier (${licenseId})`,
        severity: SEVERITY.WARN_CUSTOM_TEXT,
        category: 'unknown',
        explanation: `License identifier "${licenseId}" is not in the standard OSI allowlist; inspect full license text.`,
        source: 'identifier',
      });
      severity = maxSeverity(severity, SEVERITY.WARN_CUSTOM_TEXT);
    }
  }

  // Step 3: Fingerprint raw license text (detects MITNC-1.0 / anti-AI clauses even if metadata says "MIT" or "NOASSERTION")
  if (rawText) {
    const rawMatches = fingerprintRawText(rawText);
    for (const m of rawMatches) {
      findings.push(m);
      severity = maxSeverity(severity, m.severity);
    }

    // Special case: metadata claimed clean OSI (e.g. "MIT") but raw text contains an anti-AI or source-available rider!
    if (
      licenseId &&
      isLicenseExpressionCleanOsi(licenseId) &&
      rawMatches.some((m) => m.severity === SEVERITY.CRITICAL_DRIFT || m.severity === SEVERITY.HIGH_POLICY_BLOCK)
    ) {
      findings.push({
        ruleId: 'LICENSE_METADATA_MISMATCH',
        label: `Metadata/Text Mismatch (Declares "${licenseId}" but LICENSE text contains restricted rider)`,
        severity: SEVERITY.CRITICAL_DRIFT,
        category: 'anti-ai',
        apacheCategoryX: true,
        gplv3Section7Conflict: true,
        explanation:
          'Package metadata claims a clean OSI license while the embedded LICENSE text introduces non-OSI/anti-AI restrictions.',
        source: 'cross-check',
      });
      severity = maxSeverity(severity, SEVERITY.CRITICAL_DRIFT);
    }
  }

  // Step 4: Detect license drift from baseline / previous version
  const previousLicense = (pkg.baselineLicense || pkg.previousLicense || '').trim();
  let drifted = false;
  let driftTransition = null;

  if (previousLicense && licenseId && previousLicense.toUpperCase() !== licenseId.toUpperCase()) {
    const wasClean = isLicenseExpressionCleanOsi(previousLicense);
    const isNowClean = severity === SEVERITY.CLEAN_OSI && isLicenseExpressionCleanOsi(licenseId);
    if (wasClean && !isNowClean) {
      drifted = true;
      driftTransition = `${previousLicense} -> ${licenseId}`;
      findings.push({
        ruleId: 'SILENT_LICENSE_DRIFT',
        label: `License Drift Detected (${driftTransition})`,
        severity: SEVERITY.CRITICAL_DRIFT,
        category: 'drift',
        explanation: `Dependency silently changed license from OSI-approved "${previousLicense}" to "${licenseId}".`,
        source: 'baseline-diff',
      });
      severity = maxSeverity(severity, SEVERITY.CRITICAL_DRIFT);
    }
  }

  // Also mark drifted if known advisory or anti-AI MITNC rider is present
  const key = `${(pkg.ecosystem || 'npm').toLowerCase()}:${pkg.name}`;
  const advisory = options.advisories?.[key] || KNOWN_DRIFT_ADVISORIES[key];
  if (!drifted && advisory && severity !== SEVERITY.CLEAN_OSI) {
    if (advisory.driftedFrom && advisory.driftedTo) {
      drifted = true;
      driftTransition = `${advisory.driftedFrom} -> ${licenseId || advisory.driftedTo}`;
    }
  }

  // Step 5: GPLv3 §7 Conflict Check
  const hasGpl3Section7Trigger = findings.some((f) => f.gplv3Section7Conflict);
  const pkgCombinesGpl3WithRestriction =
    (isGpl3(licenseId) || /GNU\s+(?:AFFERO\s+)?GENERAL\s+PUBLIC\s+LICENSE\s+Version\s+3/i.test(rawText)) &&
    hasGpl3Section7Trigger;
  const projectIsGpl3WithRestrictedDep =
    (isGpl3(projectLicense) || policy === 'gplv3-strict') && hasGpl3Section7Trigger;

  if (pkgCombinesGpl3WithRestriction || projectIsGpl3WithRestrictedDep) {
    conflicts.push({
      code: 'GPLV3_SECTION_7_CONFLICT',
      title: 'GPLv3 Section 7 Additional-Restriction Conflict',
      detail: pkgCombinesGpl3WithRestriction
        ? 'Combines GPLv3 with further restrictions (anti-AI, Commons Clause, or source-available terms) that are invalid/incompatible under GPLv3 §7.'
        : 'Project GPLv3 license is incompatible with dependency field-of-use/anti-AI restrictions under GPLv3 §7.',
    });
    severity = maxSeverity(severity, SEVERITY.CRITICAL_DRIFT);
  }

  // Step 6: Apache Category-X Conflict Check
  const hasCategoryXFinding = findings.some((f) => f.apacheCategoryX);
  const isGplCategoryX =
    !canElectCleanOrBranch && (isGplFamily(licenseId) || /\bLGPL[-_ ]?[23]/i.test(licenseId));

  if (hasCategoryXFinding || isGplCategoryX) {
    const reasons = [];
    if (hasCategoryXFinding) {
      reasons.push('Non-OSI / source-available / anti-AI field-of-use restriction');
    }
    if (isGplCategoryX) {
      reasons.push('Strong/weak GPL/LGPL copyleft listed in ASF Category X');
    }
    conflicts.push({
      code: 'APACHE_CATEGORY_X',
      title: 'Apache Legal Category-X Prohibited License',
      detail: `${reasons.join('; ')} — prohibited for inclusion in Apache-2.0 distributions.`,
    });

    if (policy === 'apache-cat-x' || isApache2(projectLicense)) {
      severity = maxSeverity(severity, SEVERITY.HIGH_POLICY_BLOCK);
    }
  }

  // Step 7: Auto-Pinning Remediation Suggestion
  let remediation = null;
  if (severity !== SEVERITY.CLEAN_OSI) {
    const cleanPrior = findCleanPriorVersion(pkg, options);
    if (cleanPrior) {
      remediation = buildAutoPinRemediation(
        pkg,
        cleanPrior.version,
        cleanPrior.license,
        `Pin ${pkg.name} back to ${cleanPrior.version} (${cleanPrior.license}, via ${cleanPrior.source}) to eliminate ${severity}.`
      );
    }
  }

  return {
    name: pkg.name,
    version: pkg.version || 'unknown',
    ecosystem: pkg.ecosystem || 'npm',
    license: licenseId || (rawText ? 'CUSTOM_TEXT' : 'UNKNOWN'),
    severity,
    drifted,
    driftTransition,
    findings,
    conflicts,
    remediation,
    line: pkg.line ?? null,
    sourceFile: pkg.sourceFile || null,
  };
}
