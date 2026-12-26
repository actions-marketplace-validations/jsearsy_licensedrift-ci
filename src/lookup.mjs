/**
 * LicenseDrift CI — Optional Live Registry & Metadata Lookup (deps.dev / npm / crates.io / PyPI)
 *
 * Supports deterministic offline/fixture mode so tests and air-gapped CI runs
 * never depend on external network availability.
 */

const DEPS_DEV_SYSTEMS = {
  npm: 'npm',
  cargo: 'cargo',
  pypi: 'pypi',
  go: 'go',
};

/**
 * Fetch JSON with timeout and graceful failure.
 */
async function fetchJson(url, { fetchImpl = globalThis.fetch, timeoutMs = 4000, headers = {} } = {}) {
  if (typeof fetchImpl !== 'function') return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      headers: {
        'User-Agent': 'LicenseDrift-CI/1.0 (https://github.com/marketplace/licensedrift-ci)',
        Accept: 'application/json',
        ...headers,
      },
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Query deps.dev v3 API for package version license info.
 */
async function lookupDepsDev(ecosystem, name, version, opts) {
  const sys = DEPS_DEV_SYSTEMS[ecosystem];
  if (!sys || !version || version === 'unknown' || version === 'unpinned') return null;
  const url = `https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}`;
  const data = await fetchJson(url, opts);
  if (!data) return null;
  const licenses = Array.isArray(data.licenses) ? data.licenses.filter(Boolean) : [];
  if (licenses.length === 0) return null;
  return {
    license: licenses.join(' AND '),
    source: 'deps.dev',
  };
}

/**
 * Query npm registry for exact package version license & version history.
 */
async function lookupNpmRegistry(name, version, opts) {
  const encodedName = encodeURIComponent(name).replace('%40', '@');
  const url = `https://registry.npmjs.org/${encodedName}`;
  const data = await fetchJson(url, opts);
  if (!data || !data.versions) return null;

  const target = data.versions[version];
  const versionHistory = Object.entries(data.versions)
    .slice(-15)
    .map(([ver, meta]) => ({
      version: ver,
      license: typeof meta?.license === 'string' ? meta.license : meta?.license?.type || '',
    }))
    .filter((v) => v.license);

  const license = target
    ? typeof target.license === 'string'
      ? target.license
      : target.license?.type || ''
    : typeof data.license === 'string'
      ? data.license
      : '';

  return {
    license,
    versionHistory,
    source: 'npm-registry',
  };
}

/**
 * Query crates.io API for crate version license & version history.
 */
async function lookupCratesIo(name, version, opts) {
  const url = `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`;
  const data = await fetchJson(url, opts);
  if (!data || !Array.isArray(data.versions)) return null;

  const target = data.versions.find((v) => v.num === version);
  const versionHistory = [...data.versions]
    .reverse()
    .slice(-15)
    .map((v) => ({
      version: v.num,
      license: v.license || '',
    }))
    .filter((v) => v.license);

  return {
    license: target?.license || '',
    versionHistory,
    source: 'crates.io',
  };
}

/**
 * Query PyPI JSON API for package license.
 */
async function lookupPyPi(name, version, opts) {
  const verPath = version && version !== 'unpinned' && version !== 'unknown' ? `/${encodeURIComponent(version)}` : '';
  const url = `https://pypi.org/pypi/${encodeURIComponent(name)}${verPath}/json`;
  const data = await fetchJson(url, opts);
  if (!data || !data.info) return null;

  let license = (data.info.license_expression || data.info.license || '').trim();
  if (!license && Array.isArray(data.info.classifiers)) {
    const licClass = data.info.classifiers.find((c) => c.startsWith('License ::'));
    if (licClass) {
      license = licClass.split('::').pop().trim();
    }
  }
  return {
    license,
    source: 'pypi',
  };
}

/**
 * Lookup metadata for a single package using fixture map first, then optional live registries.
 */
export async function lookupPackageMetadata(pkg, options = {}) {
  const ecosystem = (pkg.ecosystem || 'npm').toLowerCase();
  const keyWithVer = `${ecosystem}:${pkg.name}@${pkg.version}`;
  const keyNoVer = `${ecosystem}:${pkg.name}`;

  // 1. Offline fixture lookup (deterministic testing & air-gapped CI)
  if (options.fixtures && typeof options.fixtures === 'object') {
    const fixture = options.fixtures[keyWithVer] || options.fixtures[keyNoVer];
    if (fixture) {
      return {
        license: fixture.license ?? pkg.license ?? '',
        licenseText: fixture.licenseText ?? pkg.licenseText ?? '',
        previousLicense: fixture.previousLicense ?? pkg.previousLicense ?? '',
        previousCleanVersion: fixture.previousCleanVersion ?? pkg.previousCleanVersion ?? '',
        previousCleanLicense: fixture.previousCleanLicense ?? pkg.previousCleanLicense ?? '',
        versionHistory: fixture.versionHistory ?? pkg.versionHistory,
        lookupSource: 'fixture',
      };
    }
  }

  // 2. If offline mode (default), do not make network calls
  if (!options.liveLookup) {
    return null;
  }

  const fetchOpts = {
    fetchImpl: options.fetchImpl || globalThis.fetch,
    timeoutMs: options.timeoutMs || 4000,
  };

  // Try deps.dev first for cross-ecosystem speed, then ecosystem-native registry for version history
  let result = await lookupDepsDev(ecosystem, pkg.name, pkg.version, fetchOpts);

  if (ecosystem === 'npm' && (!result || options.fetchHistory)) {
    const npmRes = await lookupNpmRegistry(pkg.name, pkg.version, fetchOpts);
    if (npmRes) {
      result = {
        license: npmRes.license || result?.license || '',
        versionHistory: npmRes.versionHistory,
        source: npmRes.source,
      };
    }
  } else if (ecosystem === 'cargo' && (!result || options.fetchHistory)) {
    const crateRes = await lookupCratesIo(pkg.name, pkg.version, fetchOpts);
    if (crateRes) {
      result = {
        license: crateRes.license || result?.license || '',
        versionHistory: crateRes.versionHistory,
        source: crateRes.source,
      };
    }
  } else if (ecosystem === 'pypi' && !result) {
    const pypiRes = await lookupPyPi(pkg.name, pkg.version, fetchOpts);
    if (pypiRes) {
      result = pypiRes;
    }
  }

  return result ? { ...result, lookupSource: result.source } : null;
}

/**
 * Enrich an array of parsed packages with fixture or live registry metadata.
 */
export async function enrichPackages(packages, options = {}) {
  if (!options.liveLookup && !options.fixtures) {
    return packages;
  }

  const cache = new Map();
  const concurrency = Math.max(1, Math.min(options.concurrency || 6, 16));
  const enriched = [...packages];

  let idx = 0;
  async function worker() {
    while (idx < enriched.length) {
      const currentIdx = idx++;
      const pkg = enriched[currentIdx];
      const cacheKey = `${pkg.ecosystem}:${pkg.name}@${pkg.version}`;

      // Skip live network lookup if package already has license & we don't need history
      const hasFixture =
        options.fixtures &&
        (options.fixtures[cacheKey] || options.fixtures[`${pkg.ecosystem}:${pkg.name}`]);
      if (!hasFixture && pkg.license && !options.fetchHistory) {
        continue;
      }

      let meta;
      if (cache.has(cacheKey)) {
        meta = cache.get(cacheKey);
      } else {
        meta = await lookupPackageMetadata(pkg, options);
        cache.set(cacheKey, meta);
      }

      if (meta) {
        enriched[currentIdx] = {
          ...pkg,
          license: pkg.license || meta.license || '',
          licenseText: pkg.licenseText || meta.licenseText || '',
          previousLicense: pkg.previousLicense || meta.previousLicense || '',
          previousCleanVersion: pkg.previousCleanVersion || meta.previousCleanVersion || '',
          previousCleanLicense: pkg.previousCleanLicense || meta.previousCleanLicense || '',
          versionHistory: pkg.versionHistory || meta.versionHistory,
          lookupSource: meta.lookupSource,
        };
      }
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, enriched.length) }, () => worker());
  await Promise.all(workers);
  return enriched;
}
