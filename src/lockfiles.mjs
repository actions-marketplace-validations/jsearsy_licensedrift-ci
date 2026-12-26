/**
 * LicenseDrift CI — Real Lockfile & Manifest Parsers
 *
 * Zero-dependency parsers for:
 *  - package-lock.json (v2 & v3, plus v1 fallback)
 *  - package.json
 *  - Cargo.lock (TOML [[package]] blocks)
 *  - requirements.txt (PEP 508 specifiers, extras, markers, hashes, inline license comments)
 *  - go.mod (single & block require directives, module & replace awareness)
 */

/**
 * Find 1-based line number of a JSON key or package entry in raw text.
 */
function findLineNumber(lines, needle, startIdx = 0) {
  for (let i = startIdx; i < lines.length; i++) {
    if (lines[i].includes(needle)) {
      return i + 1;
    }
  }
  return null;
}

/**
 * Extract package name from a package-lock.json v2/v3 packages map key.
 * Example: "node_modules/a/node_modules/@scope/pkg" -> "@scope/pkg"
 */
function extractNpmPackageName(pkgPath, entry) {
  if (entry && typeof entry.name === 'string' && entry.name.trim()) {
    return entry.name.trim();
  }
  const idx = pkgPath.lastIndexOf('node_modules/');
  if (idx !== -1) {
    return pkgPath.slice(idx + 'node_modules/'.length);
  }
  return pkgPath;
}

/**
 * Normalize npm license field (string, object { type }, or array of strings/objects).
 */
function normalizeNpmLicenseField(raw) {
  if (!raw) return '';
  if (typeof raw === 'string') return raw.trim();
  if (Array.isArray(raw)) {
    return raw
      .map((item) => (typeof item === 'string' ? item : item?.type || ''))
      .filter(Boolean)
      .join(' OR ');
  }
  if (typeof raw === 'object' && typeof raw.type === 'string') {
    return raw.type.trim();
  }
  return '';
}

/**
 * Parse package-lock.json (v2, v3, and v1 fallback).
 */
export function parsePackageLock(content, filename = 'package-lock.json') {
  let data;
  try {
    data = JSON.parse(content);
  } catch (err) {
    throw new Error(`Invalid JSON in ${filename}: ${err.message}`);
  }

  if (!data || typeof data !== 'object') {
    throw new Error(`Invalid package-lock.json structure in ${filename}`);
  }

  const lines = content.split(/\r?\n/);
  const packages = [];
  let projectLicense = '';
  let projectName = data.name || '';

  if (data.packages && typeof data.packages === 'object') {
    for (const [pkgPath, entry] of Object.entries(data.packages)) {
      if (!entry || typeof entry !== 'object') continue;

      if (pkgPath === '') {
        projectName = entry.name || projectName;
        projectLicense = normalizeNpmLicenseField(entry.license || entry.licenses);
        continue;
      }

      const name = extractNpmPackageName(pkgPath, entry);
      if (!name) continue;

      const line = findLineNumber(lines, `"${pkgPath}"`);
      packages.push({
        name,
        version: String(entry.version || 'unknown'),
        ecosystem: 'npm',
        license: normalizeNpmLicenseField(entry.license || entry.licenses),
        licenseText: typeof entry.licenseText === 'string' ? entry.licenseText : '',
        resolved: entry.resolved || '',
        dev: Boolean(entry.dev),
        optional: Boolean(entry.optional),
        previousLicense: entry.previousLicense || '',
        previousCleanVersion: entry.previousCleanVersion || '',
        previousCleanLicense: entry.previousCleanLicense || '',
        versionHistory: Array.isArray(entry.versionHistory) ? entry.versionHistory : undefined,
        path: pkgPath,
        line,
        sourceFile: filename,
      });
    }
  } else if (data.dependencies && typeof data.dependencies === 'object') {
    // Fallback for lockfileVersion 1
    const walkV1 = (deps) => {
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry || typeof entry !== 'object') continue;
        packages.push({
          name,
          version: String(entry.version || 'unknown'),
          ecosystem: 'npm',
          license: normalizeNpmLicenseField(entry.license || entry.licenses),
          licenseText: typeof entry.licenseText === 'string' ? entry.licenseText : '',
          resolved: entry.resolved || '',
          dev: Boolean(entry.dev),
          line: findLineNumber(lines, `"${name}"`),
          sourceFile: filename,
        });
        if (entry.dependencies && typeof entry.dependencies === 'object') {
          walkV1(entry.dependencies);
        }
      }
    };
    walkV1(data.dependencies);
  }

  return {
    format: 'package-lock.json',
    ecosystem: 'npm',
    lockfileVersion: data.lockfileVersion || null,
    projectName,
    projectLicense,
    packages,
  };
}

/**
 * Parse package.json manifest.
 */
export function parsePackageJson(content, filename = 'package.json') {
  let data;
  try {
    data = JSON.parse(content);
  } catch (err) {
    throw new Error(`Invalid JSON in ${filename}: ${err.message}`);
  }

  if (!data || typeof data !== 'object') {
    throw new Error(`Invalid package.json structure in ${filename}`);
  }

  const lines = content.split(/\r?\n/);
  const packages = [];
  const projectName = data.name || '';
  const projectLicense = normalizeNpmLicenseField(data.license || data.licenses);

  const sections = [
    ['dependencies', false],
    ['devDependencies', true],
    ['peerDependencies', false],
    ['optionalDependencies', false],
  ];

  const seen = new Set();
  for (const [section, isDev] of sections) {
    const map = data[section];
    if (!map || typeof map !== 'object') continue;
    for (const [name, rawVer] of Object.entries(map)) {
      if (typeof rawVer !== 'string') continue;
      const key = `${name}@${rawVer}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const cleanVer = rawVer.replace(/^[\^~>=<\s]+/, '') || rawVer;
      packages.push({
        name,
        version: cleanVer,
        versionRange: rawVer,
        ecosystem: 'npm',
        license: '',
        licenseText: '',
        dev: isDev,
        section,
        line: findLineNumber(lines, `"${name}"`),
        sourceFile: filename,
      });
    }
  }

  // Also include the root package itself if it declares a suspicious license or licenseText
  return {
    format: 'package.json',
    ecosystem: 'npm',
    projectName,
    projectLicense,
    rootLicenseText: typeof data.licenseText === 'string' ? data.licenseText : '',
    packages,
  };
}

/**
 * Parse Cargo.lock (TOML [[package]] blocks).
 */
export function parseCargoLock(content, filename = 'Cargo.lock') {
  const lines = content.split(/\r?\n/);
  const packages = [];
  let current = null;
  let pendingCommentLicense = '';

  const flush = () => {
    if (current && current.name) {
      packages.push(current);
    }
    current = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) continue;

    if (trimmed.startsWith('#')) {
      const licMatch = trimmed.match(/^#\s*license\s*:\s*(.+)$/i);
      if (licMatch) {
        if (current) {
          current.license = licMatch[1].trim();
        } else {
          pendingCommentLicense = licMatch[1].trim();
        }
      }
      continue;
    }

    if (/^\[\[package\]\]$/.test(trimmed)) {
      flush();
      current = {
        name: '',
        version: 'unknown',
        ecosystem: 'cargo',
        license: pendingCommentLicense,
        licenseText: '',
        source: '',
        checksum: '',
        line: i + 1,
        sourceFile: filename,
      };
      pendingCommentLicense = '';
      continue;
    }

    if (/^\[/.test(trimmed) && !/^\[\[package\]\]$/.test(trimmed)) {
      flush();
      continue;
    }

    if (!current) continue;

    // Parse key = "value" TOML pairs (also supports inline # license: ...)
    const kvMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*"((?:[^"\\]|\\.)*)"(?:\s*#\s*(.*))?$/);
    if (kvMatch) {
      const [, key, rawVal, inlineComment] = kvMatch;
      const val = rawVal.replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      if (key === 'name') current.name = val;
      else if (key === 'version') current.version = val;
      else if (key === 'source') current.source = val;
      else if (key === 'checksum') current.checksum = val;
      else if (key === 'license') current.license = val;
      else if (key === 'license_text' || key === 'licenseText') current.licenseText = val;

      if (inlineComment) {
        const inlineLic = inlineComment.match(/license\s*:\s*([^;|]+)/i);
        if (inlineLic) current.license = inlineLic[1].trim();
      }
    }
  }

  flush();

  return {
    format: 'Cargo.lock',
    ecosystem: 'cargo',
    projectName: '',
    projectLicense: '',
    packages,
  };
}

/**
 * Parse Python requirements.txt.
 */
export function parseRequirementsTxt(content, filename = 'requirements.txt') {
  const rawLines = content.split(/\r?\n/);
  const packages = [];

  // Rejoin backslash-continued lines while preserving start line numbers
  const logicalLines = [];
  for (let i = 0; i < rawLines.length; i++) {
    let line = rawLines[i];
    const startLine = i + 1;
    while (line.trimEnd().endsWith('\\') && i + 1 < rawLines.length) {
      line = line.trimEnd().slice(0, -1) + ' ' + rawLines[++i].trim();
    }
    logicalLines.push({ text: line, line: startLine });
  }

  for (const { text, line } of logicalLines) {
    const trimmed = text.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Skip pip options (-r, -c, --index-url, --extra-index-url, --find-links, -f, --trusted-host)
    if (/^(?:-r|-c|-f|--[a-z-]+)\b/i.test(trimmed)) continue;

    // Extract inline comment (supports `# license: MITNC-1.0` or `# licenseText: ...`)
    let specPart = trimmed;
    let commentPart = '';
    const hashIdx = trimmed.indexOf(' #');
    if (hashIdx !== -1) {
      specPart = trimmed.slice(0, hashIdx).trim();
      commentPart = trimmed.slice(hashIdx + 2).trim();
    }

    // Strip --hash=... options
    specPart = specPart.replace(/--hash=[^\s]+/g, '').trim();

    // Strip PEP 508 environment markers (; python_version < "3.12")
    const semiIdx = specPart.indexOf(';');
    if (semiIdx !== -1) {
      specPart = specPart.slice(0, semiIdx).trim();
    }

    // Handle editable installs (-e ...)
    if (specPart.startsWith('-e ')) {
      specPart = specPart.slice(3).trim();
    }

    let name = '';
    let version = 'unpinned';

    // Handle direct URL syntax: pkg @ https://...
    const atMatch = specPart.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*@\s*(.+)$/);
    if (atMatch) {
      name = atMatch[1];
      version = atMatch[2].trim();
    } else {
      // Standard PEP 508 requirement: name[extras]==1.2.3 or >=1.0,<2.0
      const reqMatch = specPart.match(
        /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([^\s,;]+))?/
      );
      if (!reqMatch) continue;
      name = reqMatch[1];
      version = reqMatch[3] ? reqMatch[3].trim() : 'unpinned';
    }

    let license = '';
    let licenseText = '';
    if (commentPart) {
      const licMatch = commentPart.match(/license\s*:\s*([^;|]+)/i);
      if (licMatch) license = licMatch[1].trim();
      const textMatch = commentPart.match(/licenseText\s*:\s*(.+)$/i);
      if (textMatch) licenseText = textMatch[1].trim();
    }

    packages.push({
      name: name.toLowerCase(),
      version,
      ecosystem: 'pypi',
      license,
      licenseText,
      line,
      sourceFile: filename,
    });
  }

  return {
    format: 'requirements.txt',
    ecosystem: 'pypi',
    projectName: '',
    projectLicense: '',
    packages,
  };
}

/**
 * Parse Go go.mod file.
 */
export function parseGoMod(content, filename = 'go.mod') {
  const lines = content.split(/\r?\n/);
  const packages = [];
  let moduleName = '';
  let goVersion = '';
  let inRequireBlock = false;
  let inReplaceBlock = false;
  const replacements = new Map();

  const parseRequireEntry = (body, lineNum) => {
    let comment = '';
    let main = body;
    const commentIdx = body.indexOf('//');
    if (commentIdx !== -1) {
      main = body.slice(0, commentIdx).trim();
      comment = body.slice(commentIdx + 2).trim();
    }
    const parts = main.split(/\s+/).filter(Boolean);
    if (parts.length < 2) return;
    const [modPath, version] = parts;
    const indirect = /\bindirect\b/i.test(comment);
    let license = '';
    const licMatch = comment.match(/license\s*:\s*([^;|]+)/i);
    if (licMatch) license = licMatch[1].trim();

    packages.push({
      name: modPath,
      version,
      ecosystem: 'go',
      license,
      licenseText: '',
      indirect,
      line: lineNum,
      sourceFile: filename,
    });
  };

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('//')) continue;

    if (inRequireBlock) {
      if (trimmed === ')') {
        inRequireBlock = false;
        continue;
      }
      parseRequireEntry(trimmed, i + 1);
      continue;
    }

    if (inReplaceBlock) {
      if (trimmed === ')') {
        inReplaceBlock = false;
        continue;
      }
      const repMatch = trimmed.match(/^([^\s]+)(?:\s+([^\s]+))?\s*=>\s*([^\s]+)(?:\s+([^\s]+))?/);
      if (repMatch) {
        replacements.set(repMatch[1], { target: repMatch[3], version: repMatch[4] || '' });
      }
      continue;
    }

    if (trimmed.startsWith('module ')) {
      moduleName = trimmed.slice('module '.length).split('//')[0].trim().replace(/^"|"$/g, '');
      continue;
    }
    if (trimmed.startsWith('go ')) {
      goVersion = trimmed.slice('go '.length).split('//')[0].trim();
      continue;
    }
    if (/^require\s*\($/.test(trimmed)) {
      inRequireBlock = true;
      continue;
    }
    if (/^replace\s*\($/.test(trimmed)) {
      inReplaceBlock = true;
      continue;
    }
    if (trimmed.startsWith('require ')) {
      parseRequireEntry(trimmed.slice('require '.length).trim(), i + 1);
      continue;
    }
    if (trimmed.startsWith('replace ')) {
      const repMatch = trimmed
        .slice('replace '.length)
        .trim()
        .match(/^([^\s]+)(?:\s+([^\s]+))?\s*=>\s*([^\s]+)(?:\s+([^\s]+))?/);
      if (repMatch) {
        replacements.set(repMatch[1], { target: repMatch[3], version: repMatch[4] || '' });
      }
    }
  }

  // Apply replacements metadata if present
  for (const pkg of packages) {
    const rep = replacements.get(pkg.name);
    if (rep && rep.version) {
      pkg.replacedBy = `${rep.target}@${rep.version}`;
    }
  }

  return {
    format: 'go.mod',
    ecosystem: 'go',
    projectName: moduleName,
    goVersion,
    projectLicense: '',
    packages,
  };
}

/**
 * Parse pnpm-lock.yaml (v6 and v9 `packages:` / `snapshots:` entries).
 * Supports both `/pkg@1.2.3:` (v6) and `pkg@1.2.3:` / `'@scope/pkg@1.2.3':` (v9) formats.
 */
export function parsePnpmLock(content, filename = 'pnpm-lock.yaml') {
  const lines = String(content || '').split(/\r?\n/);
  const packages = [];
  const seen = new Set();
  let inPackages = false;
  let currentPkg = null;

  const parsePnpmKey = (rawKey) => {
    let key = rawKey.trim().replace(/^['"]|['"]$/g, '');
    if (key.startsWith('/')) key = key.slice(1);
    // Strip peer dependency suffix like `(react@18.2.0)` or `_react@18.2.0`
    const parenIdx = key.indexOf('(');
    if (parenIdx !== -1) key = key.slice(0, parenIdx);
    const atIdx = key.lastIndexOf('@');
    if (atIdx <= 0) return null;
    const name = key.slice(0, atIdx).trim();
    const version = key.slice(atIdx + 1).split('_')[0].trim();
    if (!name || !version) return null;
    return { name, version };
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Top-level YAML section header (no leading indentation)
    if (!line.startsWith(' ') && !line.startsWith('\t')) {
      inPackages = trimmed === 'packages:' || trimmed === 'snapshots:';
      currentPkg = null;
      continue;
    }

    if (!inPackages) continue;

    // 2-space indented package entry under packages:/snapshots:
    const entryMatch = line.match(/^  (['"]?[^:\s][^:]*['"]?):\s*$/);
    if (entryMatch) {
      const parsed = parsePnpmKey(entryMatch[1]);
      if (parsed) {
        const dedupeKey = `${parsed.name}@${parsed.version}`;
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          currentPkg = {
            name: parsed.name,
            version: parsed.version,
            ecosystem: 'npm',
            license: '',
            licenseText: '',
            dev: false,
            line: i + 1,
            sourceFile: filename,
          };
          packages.push(currentPkg);
        } else {
          currentPkg = null;
        }
      } else {
        currentPkg = null;
      }
      continue;
    }

    // Optional inline metadata under a package block (e.g., dev: true, license: MIT)
    if (currentPkg && /^    \w/.test(line)) {
      const devMatch = trimmed.match(/^dev:\s*(true|false)$/i);
      if (devMatch) {
        currentPkg.dev = devMatch[1].toLowerCase() === 'true';
      }
      const licMatch = trimmed.match(/^license:\s*['"]?(.+?)['"]?$/i);
      if (licMatch) {
        currentPkg.license = licMatch[1].trim();
      }
    }
  }

  return {
    format: 'pnpm-lock.yaml',
    ecosystem: 'npm',
    projectName: '',
    projectLicense: '',
    packages,
  };
}

/**
 * Parse yarn.lock (Yarn Classic v1 and Yarn Berry v2+/v4 YAML format).
 */
export function parseYarnLock(content, filename = 'yarn.lock') {
  const lines = String(content || '').split(/\r?\n/);
  const packages = [];
  const seen = new Set();
  let currentName = null;
  let currentLine = 1;
  let currentVersion = '';
  let currentLicense = '';

  const extractYarnPkgName = (header) => {
    const firstSpec = header.split(',')[0].trim().replace(/^['"]|['"]$/g, '');
    // Berry format: "lodash@npm:^4.17.21" or "@scope/pkg@npm:^1.0.0"
    const berryMatch = firstSpec.match(/^(@?[^@]+)@[^:]+:/);
    if (berryMatch) return berryMatch[1].trim();
    // Classic format: "lodash@^4.17.21" or "@scope/pkg@^1.0.0"
    const lastAt = firstSpec.lastIndexOf('@');
    if (lastAt > 0) return firstSpec.slice(0, lastAt).trim();
    return null;
  };

  const flush = () => {
    if (!currentName || !currentVersion) return;
    const dedupeKey = `${currentName}@${currentVersion}`;
    if (!seen.has(dedupeKey)) {
      seen.add(dedupeKey);
      packages.push({
        name: currentName,
        version: currentVersion,
        ecosystem: 'npm',
        license: currentLicense,
        licenseText: '',
        dev: false,
        line: currentLine,
        sourceFile: filename,
      });
    }
    currentName = null;
    currentVersion = '';
    currentLicense = '';
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Top-level package block header
    if (!line.startsWith(' ') && !line.startsWith('\t') && trimmed.endsWith(':')) {
      flush();
      const rawHeader = trimmed.slice(0, -1).trim();
      if (rawHeader === '__metadata') continue;
      currentName = extractYarnPkgName(rawHeader);
      currentLine = i + 1;
      continue;
    }

    if (!currentName) continue;

    // Both Classic (`version "1.2.3"`) and Berry (`version: 1.2.3`)
    const verMatch = trimmed.match(/^version[:\s]+['"]?([^'"]+)['"]?$/);
    if (verMatch) {
      currentVersion = verMatch[1].trim();
      continue;
    }
    const licMatch = trimmed.match(/^license[:\s]+['"]?([^'"]+)['"]?$/i);
    if (licMatch) {
      currentLicense = licMatch[1].trim();
    }
  }
  flush();

  return {
    format: 'yarn.lock',
    ecosystem: 'npm',
    projectName: '',
    projectLicense: '',
    packages,
  };
}

/**
 * Parse Python uv.lock (TOML `[[package]]` blocks with `name`, `version`, optional license comments).
 */
export function parseUvLock(content, filename = 'uv.lock') {
  const lines = String(content || '').split(/\r?\n/);
  const packages = [];
  let current = null;

  const flush = () => {
    if (current && current.name) {
      packages.push(current);
    }
    current = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed === '[[package]]') {
      flush();
      current = {
        name: '',
        version: 'unknown',
        ecosystem: 'pypi',
        license: '',
        licenseText: '',
        dev: false,
        line: i + 1,
        sourceFile: filename,
      };
      continue;
    }
    if (!current) continue;
    if (trimmed.startsWith('[[') && trimmed !== '[[package]]') {
      // Nested array table like [[package.wheels]] — keep current package active for metadata
      continue;
    }
    if (trimmed.startsWith('[') && !trimmed.startsWith('[package.')) {
      flush();
      continue;
    }

    const nameMatch = trimmed.match(/^name\s*=\s*"([^"]+)"/);
    if (nameMatch && !current.name) {
      current.name = nameMatch[1].trim();
      continue;
    }
    const verMatch = trimmed.match(/^version\s*=\s*"([^"]+)"/);
    if (verMatch && current.version === 'unknown') {
      current.version = verMatch[1].trim();
      continue;
    }
    const licMatch = trimmed.match(/^license\s*=\s*"([^"]+)"/) || trimmed.match(/^#\s*license:\s*(.+)$/i);
    if (licMatch) {
      current.license = licMatch[1].trim();
    }
  }
  flush();

  return {
    format: 'uv.lock',
    ecosystem: 'pypi',
    projectName: '',
    projectLicense: '',
    packages,
  };
}

/**
 * Auto-detect lockfile format from filename and/or content.
 */
export function detectLockfileFormat(content, filename = '') {
  const lower = (filename || '').toLowerCase().split('/').pop() || '';

  if (lower === 'package-lock.json' || lower === 'npm-shrinkwrap.json') return 'package-lock.json';
  if (lower === 'package.json') return 'package.json';
  if (lower === 'pnpm-lock.yaml' || lower === 'pnpm-lock.yml') return 'pnpm-lock.yaml';
  if (lower === 'yarn.lock') return 'yarn.lock';
  if (lower === 'uv.lock') return 'uv.lock';
  if (lower === 'cargo.lock') return 'Cargo.lock';
  if (lower === 'go.mod') return 'go.mod';
  if (lower.includes('requirements') && lower.endsWith('.txt')) return 'requirements.txt';

  const trimmed = (content || '').trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && (parsed.lockfileVersion || parsed.packages)) {
        return 'package-lock.json';
      }
      return 'package.json';
    } catch {
      return 'package-lock.json';
    }
  }

  if (/^lockfileVersion:\s*['"]?\d/m.test(trimmed)) return 'pnpm-lock.yaml';
  if (/yarn lockfile v1/i.test(trimmed) || /^__metadata:\s*$/m.test(trimmed)) return 'yarn.lock';
  if (/\[\[package\]\]/.test(trimmed)) {
    if (/requires-python\s*=|sdist\s*=|wheels\s*=/i.test(trimmed)) return 'uv.lock';
    return 'Cargo.lock';
  }
  if (/^module\s+\S+/m.test(trimmed) && (/\brequire\b/.test(trimmed) || /^go\s+\d+\.\d+/m.test(trimmed))) {
    return 'go.mod';
  }
  return 'requirements.txt';
}

/**
 * Parse any supported lockfile/manifest format.
 */
export function parseLockfile(content, options = {}) {
  const filename = options.filename || '';
  const format = options.format || detectLockfileFormat(content, filename);

  switch (format) {
    case 'package-lock.json':
      return parsePackageLock(content, filename || 'package-lock.json');
    case 'package.json':
      return parsePackageJson(content, filename || 'package.json');
    case 'pnpm-lock.yaml':
    case 'pnpm-lock.yml':
      return parsePnpmLock(content, filename || 'pnpm-lock.yaml');
    case 'yarn.lock':
      return parseYarnLock(content, filename || 'yarn.lock');
    case 'uv.lock':
      return parseUvLock(content, filename || 'uv.lock');
    case 'Cargo.lock':
    case 'cargo.lock':
      return parseCargoLock(content, filename || 'Cargo.lock');
    case 'requirements.txt':
    case 'requirements':
      return parseRequirementsTxt(content, filename || 'requirements.txt');
    case 'go.mod':
      return parseGoMod(content, filename || 'go.mod');
    default:
      throw new Error(`Unsupported lockfile format: ${format}`);
  }
}
