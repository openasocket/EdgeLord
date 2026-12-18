#!/usr/bin/env node
'use strict';
// Safe, optional local adversarial-tool installer for EdgeLord (Ruckus Ron / Ronica).
// Pure Node >= 18 stdlib; zero external npm dependencies.
// Security invariants:
//   - Zero remote shell-pipe downloads (no piped download-to-shell scripts) — ever.
//   - Every subprocess runs with `shell: false` and scrubbed child env (`scrubChildEnv`).
//   - Strict `fs.lstatSync` fail-closed symlink verification on target/output/manifest/bin paths.
//   - `--enclave` (or CREW_ENCLAVE=1 / EDGELORD_ENCLAVE=1) refuses all network/installer execution
//     fail-closed while permitting offline `--check` / `--dry-run` inspection with zero network I/O.
//   - `--json` output strictly capped at <= 8192 UTF-8 bytes and OPSEC-sanitized.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  assertNotProtectedOutputPath,
  writeAtomicNoFollow,
  getHomeDir,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');
const {
  resolveGraphOwnership,
  CREW_GRAPH_REPO_URL,
} = require('../hooks/tooling');
const {
  stripInvisibleChars,
  sanitizeText,
  findSensitiveViolation,
} = require('../hooks/campaign');
const {
  hasPathDlpViolation,
  findSecret,
  findSourceDlpViolation,
} = require('../hooks/guard');
const {
  MAX_SUMMARY_BYTES,
  scrubChildEnv,
} = require('../engine/chaos-runner');

const PROBE_TIMEOUT_MS = 5000;
const INSTALL_TIMEOUT_MS = 300000;
const DOWNLOAD_TIMEOUT_MS = 60000;
const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const MAX_RELEASE_ARCHIVE_BYTES = 16 * 1024 * 1024;
const MAX_RELEASE_BINARY_BYTES = 16 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES = 64 * 1024;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const TOOL_NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const MIN_CREW_GRAPH_VERSION = '0.4.0';
const SEMVER_RE = /\bv?(\d+)\.(\d+)\.(\d+)\b/;

const CREW_GRAPH_RELEASE_BASE_URL = 'https://github.com/openasocket/crew-graph/releases/latest/download';
const ALLOWED_RELEASE_HOSTS = Object.freeze([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'github-releases.githubusercontent.com',
]);

const CREW_GRAPH_RELEASE_TARGETS = Object.freeze({
  'darwin:arm64': Object.freeze({
    asset: 'crew-graph-aarch64-apple-darwin.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'darwin:x64': Object.freeze({
    asset: 'crew-graph-x86_64-apple-darwin.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:x64': Object.freeze({
    asset: 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:arm64': Object.freeze({
    asset: 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
    format: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'win32:x64': Object.freeze({
    asset: 'crew-graph-x86_64-pc-windows-msvc.zip',
    format: 'zip',
    binaryName: 'crew-graph.exe',
  }),
});

/**
 * Canonical optional local adversarial tools managed by EdgeLord.
 * Every install strategy uses direct package-manager argv arrays with `shell: false`.
 * Zero remote script downloads or shell pipelines (piped download-to-shell is strictly forbidden).
 */
const TOOL_CATALOG = Object.freeze({
  schemathesis: Object.freeze({
    id: 'schemathesis',
    binary: 'schemathesis',
    versionArgs: Object.freeze(['--version']),
    purpose: 'Loopback-only OpenAPI property fuzzing',
    strategies: Object.freeze({
      darwin: Object.freeze([
        Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'schemathesis']) }),
        Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'schemathesis']) }),
      ]),
      linux: Object.freeze([
        Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'schemathesis']) }),
        Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'schemathesis']) }),
      ]),
      win32: Object.freeze([
        Object.freeze({ manager: 'uv', args: Object.freeze(['tool', 'install', 'schemathesis']) }),
        Object.freeze({ manager: 'pipx', args: Object.freeze(['install', 'schemathesis']) }),
      ]),
    }),
  }),
  toxiproxy: Object.freeze({
    id: 'toxiproxy',
    binary: 'toxiproxy-cli',
    versionArgs: Object.freeze(['--version']),
    purpose: 'Loopback TCP fault injection (latency, timeout, reset_peer, slicer)',
    strategies: Object.freeze({
      darwin: Object.freeze([
        Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'shopify/shopify/toxiproxy']) }),
      ]),
      linux: Object.freeze([
        Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'shopify/shopify/toxiproxy']) }),
        Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/Shopify/toxiproxy/v2/cmd/cli@latest']) }),
      ]),
      win32: Object.freeze([
        Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'toxiproxy']) }),
        Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/Shopify/toxiproxy/v2/cmd/cli@latest']) }),
      ]),
    }),
  }),
  k6: Object.freeze({
    id: 'k6',
    binary: 'k6',
    versionArgs: Object.freeze(['version']),
    purpose: 'Loopback-only constant-arrival-rate local load spikes',
    strategies: Object.freeze({
      darwin: Object.freeze([
        Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'k6']) }),
      ]),
      linux: Object.freeze([
        Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'k6']) }),
        Object.freeze({ manager: 'go', args: Object.freeze(['install', 'go.k6.io/k6@latest']) }),
      ]),
      win32: Object.freeze([
        Object.freeze({ manager: 'winget', args: Object.freeze(['install', '--id', 'k6.k6', '--exact', '--silent']) }),
        Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'k6', '-y']) }),
      ]),
    }),
  }),
  vegeta: Object.freeze({
    id: 'vegeta',
    binary: 'vegeta',
    versionArgs: Object.freeze(['-version']),
    purpose: 'Loopback-only HTTP load-spike generator and latency reporter',
    strategies: Object.freeze({
      darwin: Object.freeze([
        Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'vegeta']) }),
        Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/tsenart/vegeta@latest']) }),
      ]),
      linux: Object.freeze([
        Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'vegeta']) }),
        Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/tsenart/vegeta@latest']) }),
      ]),
      win32: Object.freeze([
        Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'vegeta']) }),
        Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/tsenart/vegeta@latest']) }),
      ]),
    }),
  }),
  'cargo-fuzz': Object.freeze({
    id: 'cargo-fuzz',
    binary: 'cargo',
    versionArgs: Object.freeze(['fuzz', '--version']),
    purpose: 'Rust libFuzzer target harness runner',
    strategies: Object.freeze({
      darwin: Object.freeze([
        Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-fuzz']) }),
      ]),
      linux: Object.freeze([
        Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-fuzz']) }),
      ]),
      win32: Object.freeze([
        Object.freeze({ manager: 'cargo', args: Object.freeze(['install', '--locked', 'cargo-fuzz']) }),
      ]),
    }),
  }),
  'crew-graph': Object.freeze({
    id: 'crew-graph',
    binary: 'crew-graph',
    versionArgs: Object.freeze(['--version']),
    minVersion: MIN_CREW_GRAPH_VERSION,
    purpose: 'Standalone pure-Rust 25-language code-graph builder (AGPL-3.0-only) producing .crew/graph.json',
    homepage: CREW_GRAPH_REPO_URL,
    releaseBaseUrl: CREW_GRAPH_RELEASE_BASE_URL,
    strategies: Object.freeze({
      darwin: Object.freeze([
        Object.freeze({
          manager: 'cargo',
          args: Object.freeze([
            'install',
            '--git',
            'https://github.com/openasocket/crew-graph.git',
            '--locked',
            'crew-graph',
          ]),
        }),
      ]),
      linux: Object.freeze([
        Object.freeze({
          manager: 'cargo',
          args: Object.freeze([
            'install',
            '--git',
            'https://github.com/openasocket/crew-graph.git',
            '--locked',
            'crew-graph',
          ]),
        }),
      ]),
      win32: Object.freeze([
        Object.freeze({
          manager: 'cargo',
          args: Object.freeze([
            'install',
            '--git',
            'https://github.com/openasocket/crew-graph.git',
            '--locked',
            'crew-graph',
          ]),
        }),
      ]),
    }),
  }),
});

const SUPPORTED_TOOLS = Object.freeze(Object.keys(TOOL_CATALOG));

const MANAGER_VERSION_ARGS = Object.freeze({
  brew: Object.freeze(['--version']),
  uv: Object.freeze(['--version']),
  pipx: Object.freeze(['--version']),
  go: Object.freeze(['version']),
  cargo: Object.freeze(['--version']),
  scoop: Object.freeze(['--version']),
  winget: Object.freeze(['--version']),
  choco: Object.freeze(['--version']),
});

class ToolInstallerError extends Error {
  constructor(code, message, exitCode = 2) {
    super(message);
    this.name = 'ToolInstallerError';
    this.code = code;
    this.exitCode = exitCode;
  }
}

function sanitizeBrief(raw, maxLen = 180) {
  let s = stripInvisibleChars(String(raw == null ? '' : raw)).replace(/[\u2028\u2029\r\n\t]+/g, ' ');
  s = sanitizeText(s, maxLen);
  if (findSensitiveViolation(s) || findSecret(s, 'full') || findSourceDlpViolation(s) || hasPathDlpViolation(s)) {
    return '[redacted]';
  }
  return s.trim();
}

function parseSemver(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const match = raw.match(SEMVER_RE);
  if (!match) return null;
  return `${Number(match[1])}.${Number(match[2])}.${Number(match[3])}`;
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  const aParts = pa.split('.').map(Number);
  const bParts = pb.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (aParts[i] < bParts[i]) return -1;
    if (aParts[i] > bParts[i]) return 1;
  }
  return 0;
}

function evaluateCrewGraphVersion(versionText, minVersion = MIN_CREW_GRAPH_VERSION) {
  const installedVersion = parseSemver(versionText);
  const cmp = installedVersion && minVersion ? compareSemver(installedVersion, minVersion) : null;
  return {
    installedVersion,
    minVersion: minVersion || MIN_CREW_GRAPH_VERSION,
    outdated: cmp !== null && cmp < 0,
  };
}

function isEnclaveActive(opts, env = process.env) {
  if (opts && opts.enclave === true) return true;
  const safeEnv = env || {};
  const flag = String(safeEnv.CREW_ENCLAVE || safeEnv.EDGELORD_ENCLAVE || '').trim().toLowerCase();
  if (flag === '1' || flag === 'true' || flag === 'yes' || flag === 'on') return true;
  if (typeof safeEnv.CREW_ENCLAVE_ID === 'string' && safeEnv.CREW_ENCLAVE_ID.trim() !== '') return true;
  return false;
}

/**
 * Strict fail-closed `fs.lstatSync` verification on a filesystem path and its ancestors.
 * Rejects NUL bytes, UNC prefixes, symlinks on leaf or ancestor directories, and non-matching types.
 */
function verifyPathNoSymlinkLstat(rawPath, options = {}) {
  const label = options.label || 'path';
  const cwd = path.resolve(options.cwd || process.cwd());
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new ToolInstallerError('INVALID_PATH', `Invalid ${label}: expected non-empty path`, 2);
  }
  if (rawPath.includes('\0') || /^\\\\[^\\]/.test(rawPath) || /^\/\/[^/]/.test(rawPath)) {
    throw new ToolInstallerError('INVALID_PATH', `Refusing NUL byte or UNC prefix in ${label}`, 2);
  }
  const resolved = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(cwd, rawPath);

  if (options.rejectProtected) {
    try {
      assertNotProtectedOutputPath(resolved, label);
    } catch (err) {
      throw new ToolInstallerError('PROTECTED_PATH', sanitizeBrief(err.message || String(err)), 2);
    }
  }

  try {
    assertNoAncestorSymlinks(resolved, label, options.stopDir || null);
  } catch (err) {
    throw new ToolInstallerError('SYMLINK_REJECTED', sanitizeBrief(err.message || String(err)), 2);
  }

  let st = null;
  try {
    st = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (options.mustExist) {
        throw new ToolInstallerError('PATH_NOT_FOUND', `${label} does not exist`, 2);
      }
      return { resolved, stat: null };
    }
    throw new ToolInstallerError('FS_ERROR', sanitizeBrief(err.message || String(err)), 2);
  }

  if (st.isSymbolicLink()) {
    throw new ToolInstallerError('SYMLINK_REJECTED', `Refusing symlink at ${label}`, 2);
  }
  if (options.expectDir && !st.isDirectory()) {
    throw new ToolInstallerError('INVALID_PATH', `Expected directory at ${label}`, 2);
  }
  if (options.expectFile && !st.isFile()) {
    throw new ToolInstallerError('INVALID_PATH', `Expected regular file at ${label}`, 2);
  }
  return { resolved, stat: st };
}

/**
 * Resolves a binary inside a directory using `fs.lstatSync` fail-closed.
 * When `strictNoSymlink` is true (e.g. user-supplied `--bin-dir`), symlinks fail closed immediately.
 */
function findBinaryInDir(dir, name, options = {}) {
  const strictNoSymlink = Boolean(options.strictNoSymlink);
  const isWin = (options.platform || process.platform) === 'win32';
  const candidates = isWin ? [`${name}.exe`, `${name}.cmd`, `${name}.bat`, name] : [name];

  for (const cand of candidates) {
    const fullPath = path.join(dir, cand);
    let lst;
    try {
      lst = fs.lstatSync(fullPath);
    } catch {
      continue;
    }
    if (lst.isSymbolicLink()) {
      if (strictNoSymlink) {
        throw new ToolInstallerError(
          'SYMLINK_REJECTED',
          `Refusing symlinked executable "${cand}" in trusted bin directory`,
          2
        );
      }
      // On system PATH (e.g. Homebrew /opt/homebrew/bin), verify symlink target is a regular executable file.
      let targetStat;
      try {
        targetStat = fs.statSync(fullPath);
      } catch {
        continue;
      }
      if (!targetStat.isFile()) continue;
      if (!isWin && (targetStat.mode & 0o111) === 0) continue;
      return { path: fullPath, isSymlink: true };
    }
    if (!lst.isFile()) continue;
    if (!isWin && (lst.mode & 0o111) === 0) continue;
    return { path: fullPath, isSymlink: false };
  }
  return null;
}

function resolveExecutable(name, options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  if (options.binDir) {
    const foundInBin = findBinaryInDir(options.binDir, name, { strictNoSymlink: true, platform });
    if (foundInBin) return foundInBin;
  }
  const rawPath = String((env && (env.PATH || env.Path)) || '');
  const dirs = rawPath.split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const found = findBinaryInDir(dir, name, { strictNoSymlink: false, platform });
    if (found) return found;
  }
  if (name === 'crew-graph' && (!env || env.PATH !== '')) {
    const extraDirs = [];
    try {
      extraDirs.push(path.join(resolveCrewConfigDir(env), 'bin'));
    } catch {
      // ignore
    }
    const home = getHomeDir(env);
    if (home) {
      extraDirs.push(path.join(home, '.local', 'bin'));
      extraDirs.push(path.join(home, '.cargo', 'bin'));
    }
    for (const dir of extraDirs) {
      const found = findBinaryInDir(dir, name, { strictNoSymlink: true, platform });
      if (found) return found;
    }
  }
  return null;
}

function getCrewGraphReleaseTarget(platform = process.platform, arch = process.arch) {
  const key = `${platform}:${arch}`;
  const spec = CREW_GRAPH_RELEASE_TARGETS[key];
  if (!spec) return null;
  return {
    ...spec,
    url: `${CREW_GRAPH_RELEASE_BASE_URL}/${spec.asset}`,
    checksumsUrl: `${CREW_GRAPH_RELEASE_BASE_URL}/SHA256SUMS.txt`,
  };
}

function parseSha256Sums(sumsText, assetName) {
  if (typeof sumsText !== 'string' || typeof assetName !== 'string' || !assetName.trim()) {
    return null;
  }
  const wanted = assetName.trim();
  for (const line of sumsText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const m = trimmed.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!m) continue;
    const digest = m[1].toLowerCase();
    const rawFile = m[2].trim().replace(/^\.\//, '');
    if (rawFile === wanted || path.posix.basename(rawFile) === wanted) {
      return digest;
    }
  }
  return null;
}

function verifyBufferSha256(buffer, expectedHex) {
  if (!Buffer.isBuffer(buffer) || typeof expectedHex !== 'string' || !SHA256_HEX_RE.test(expectedHex.trim())) {
    return { ok: false, actual: null };
  }
  const actual = crypto.createHash('sha256').update(buffer).digest('hex');
  const expected = expectedHex.trim().toLowerCase();
  const ok = crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
  return { ok, actual };
}

/**
 * Pure-Node USTAR `.tar.gz` extractor for a single expected regular binary file.
 * Rejects path traversal, absolute paths, symlinks, hardlinks, and oversized payloads.
 */
function extractTarGzSingleBinary(gzBuffer, expectedBinaryName) {
  const tarBuf = zlib.gunzipSync(gzBuffer, { maxOutputLength: MAX_RELEASE_BINARY_BYTES * 2 });
  let offset = 0;
  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;

    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const fullName = rawPrefix ? `${rawPrefix}/${rawName}` : rawName;
    const typeFlag = header[156];
    const sizeOctal = header.subarray(124, 136).toString('utf8').replace(/\0.*$/, '').trim();
    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    if (!Number.isFinite(size) || size < 0 || size > MAX_RELEASE_BINARY_BYTES) {
      throw new ToolInstallerError('ARCHIVE_INVALID', 'Invalid or oversized entry in crew-graph archive', 1);
    }

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tarBuf.length) {
      throw new ToolInstallerError('ARCHIVE_INVALID', 'Truncated crew-graph tar archive', 1);
    }

    const normalized = fullName.replace(/^\.\//, '');
    if (normalized.includes('..') || normalized.startsWith('/')) {
      throw new ToolInstallerError('ARCHIVE_INVALID', 'Refusing unsafe path in crew-graph archive', 1);
    }
    const isRegular = typeFlag === 0 || typeFlag === 48; // '\0' or '0'
    if (isRegular && path.posix.basename(normalized) === expectedBinaryName) {
      if (size <= 0 || size > MAX_RELEASE_BINARY_BYTES) {
        throw new ToolInstallerError('ARCHIVE_INVALID', 'Invalid crew-graph binary size in archive', 1);
      }
      return Buffer.from(tarBuf.subarray(dataStart, dataEnd));
    }

    const paddedBlocks = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedBlocks;
  }
  throw new ToolInstallerError('ARCHIVE_MISSING_BINARY', `Binary "${expectedBinaryName}" not found in archive`, 1);
}

function downloadHttpsBoundedSync(urlStr, maxBytes, env = process.env) {
  const helperScript = [
    "'use strict';",
    "const https = require('https');",
    "const allowed = new Set(JSON.parse(process.argv[2]));",
    "const maxBytes = Number(process.argv[3]);",
    "function fetchUrl(rawUrl, redirects) {",
    "  if (redirects > 5) { process.stderr.write('too many redirects'); process.exit(2); }",
    "  let u; try { u = new URL(rawUrl); } catch { process.stderr.write('invalid url'); process.exit(2); }",
    "  if (u.protocol !== 'https:' || !allowed.has(u.hostname)) { process.stderr.write('disallowed host'); process.exit(2); }",
    "  const req = https.get(u, { headers: { 'User-Agent': 'edgelord-install-tools' } }, (res) => {",
    "    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {",
    "      res.resume(); return fetchUrl(new URL(res.headers.location, u).toString(), redirects + 1);",
    "    }",
    "    if (res.statusCode !== 200) { process.stderr.write('http ' + res.statusCode); process.exit(1); }",
    "    const chunks = []; let total = 0;",
    "    res.on('data', (c) => { total += c.length; if (total > maxBytes) { req.destroy(); process.stderr.write('oversized'); process.exit(2); } chunks.push(c); });",
    "    res.on('end', () => { process.stdout.write(Buffer.concat(chunks)); });",
    "  });",
    "  req.on('error', (e) => { process.stderr.write(String(e.message || e)); process.exit(1); });",
    "}",
    "fetchUrl(process.argv[1], 0);",
  ].join('\n');

  const res = spawnSync(
    process.execPath,
    ['-e', helperScript, urlStr, JSON.stringify(ALLOWED_RELEASE_HOSTS), String(maxBytes)],
    {
      env: scrubChildEnv(env),
      shell: false,
      timeout: DOWNLOAD_TIMEOUT_MS,
      maxBuffer: maxBytes + 65536,
      windowsHide: true,
    }
  );
  if (res.error || res.status !== 0 || !Buffer.isBuffer(res.stdout) || res.stdout.length === 0) {
    return { ok: false, error: sanitizeBrief((res.stderr && res.stderr.toString('utf8')) || (res.error && res.error.message) || 'download failed', 120) };
  }
  return { ok: true, buffer: res.stdout };
}

function resolveCrewGraphInstallDir(options = {}) {
  if (options.binDir) return options.binDir;
  const env = options.env || process.env;
  const crewBin = path.join(resolveCrewConfigDir(env), 'bin');
  return crewBin;
}

function installCrewGraphPrebuilt(options = {}) {
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const target = getCrewGraphReleaseTarget(platform, arch);
  if (!target || target.format !== 'tar.gz') {
    return { attempted: false, ok: false, fallbackAllowed: true, reason: 'No tar.gz prebuilt release for platform/arch' };
  }

  let sumsText = null;
  let archiveBuf = null;
  if (typeof options.fetchPrebuiltRelease === 'function') {
    const custom = options.fetchPrebuiltRelease(target);
    if (!custom || !custom.ok) {
      return { attempted: true, ok: false, fallbackAllowed: true, reason: sanitizeBrief((custom && custom.error) || 'prebuilt fetch unavailable', 120) };
    }
    sumsText = String(custom.sumsText || '');
    archiveBuf = Buffer.isBuffer(custom.archiveBuffer) ? custom.archiveBuffer : Buffer.from(custom.archiveBuffer || '');
  } else {
    const sumsRes = downloadHttpsBoundedSync(target.checksumsUrl, MAX_CHECKSUMS_BYTES, options.env);
    if (!sumsRes.ok) {
      return { attempted: true, ok: false, fallbackAllowed: true, reason: `SHA256SUMS fetch failed: ${sumsRes.error}` };
    }
    const archiveRes = downloadHttpsBoundedSync(target.url, MAX_RELEASE_ARCHIVE_BYTES, options.env);
    if (!archiveRes.ok) {
      return { attempted: true, ok: false, fallbackAllowed: true, reason: `Release archive fetch failed: ${archiveRes.error}` };
    }
    sumsText = sumsRes.buffer.toString('utf8');
    archiveBuf = archiveRes.buffer;
  }

  const expectedHash = parseSha256Sums(sumsText, target.asset);
  if (!expectedHash) {
    return { attempted: true, ok: false, fallbackAllowed: false, status: 'checksum-mismatch', reason: `Missing SHA-256 entry for ${target.asset}` };
  }
  const verified = verifyBufferSha256(archiveBuf, expectedHash);
  if (!verified.ok) {
    return { attempted: true, ok: false, fallbackAllowed: false, status: 'checksum-mismatch', reason: `SHA-256 verification failed for ${target.asset}` };
  }

  const binaryBuf = extractTarGzSingleBinary(archiveBuf, target.binaryName);
  const installDir = resolveCrewGraphInstallDir(options);
  assertNoAncestorSymlinks(installDir, 'crew-graph install dir');
  assertNotSymlinkIfExists(installDir, 'crew-graph install dir');
  fs.mkdirSync(installDir, { recursive: true, mode: 0o755 });
  const destPath = path.join(installDir, target.binaryName);
  assertNoAncestorSymlinks(destPath, 'crew-graph binary');
  assertNotSymlinkIfExists(destPath, 'crew-graph binary');
  writeAtomicNoFollow(destPath, binaryBuf, 'crew-graph binary', 0o755);

  return {
    attempted: true,
    ok: true,
    fallbackAllowed: false,
    destPath,
    sha256: verified.actual,
    asset: target.asset,
  };
}

function runDirectSubprocess(command, args, options = {}) {
  const env = scrubChildEnv(options.env || process.env);
  const cwd = path.resolve(options.cwd || process.cwd());
  const timeout = Math.max(1000, Math.min(INSTALL_TIMEOUT_MS, Math.floor(Number(options.timeoutMs) || PROBE_TIMEOUT_MS)));

  const res = spawnSync(command, args, {
    cwd,
    env,
    shell: false,
    encoding: 'utf8',
    timeout,
    maxBuffer: MAX_BUFFER_BYTES,
    windowsHide: true,
  });

  return {
    exitCode: typeof res.status === 'number' ? res.status : null,
    signal: res.signal || null,
    timedOut: Boolean(res.error && res.error.code === 'ETIMEDOUT'),
    errorCode: res.error && res.error.code ? String(res.error.code) : null,
    error: res.error ? sanitizeBrief(res.error.message || res.error.code || res.error, 160) : null,
    stdout: String(res.stdout || ''),
    stderr: String(res.stderr || ''),
  };
}

function probeTool(spec, options = {}) {
  const resolvedBin = resolveExecutable(spec.binary, options);
  if (!resolvedBin) {
    return { available: false, version: null, reason: `${spec.binary} not found on PATH` };
  }
  const res = runDirectSubprocess(resolvedBin.path, [...spec.versionArgs], {
    cwd: options.cwd,
    env: options.env,
    timeoutMs: PROBE_TIMEOUT_MS,
  });
  if (res.error || res.exitCode !== 0) {
    return {
      available: false,
      version: null,
      reason: res.timedOut
        ? `${spec.binary} probe timed out`
        : `${spec.binary} probe failed (exit ${res.exitCode === null ? 'error' : res.exitCode})`,
    };
  }
  const firstLine = `${res.stdout}\n${res.stderr}`
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean) || '';
  return {
    available: true,
    version: sanitizeBrief(firstLine, 80) || 'installed',
    reason: null,
  };
}

function selectInstallStrategy(spec, options = {}) {
  const platform = options.platform || process.platform;
  const list = spec.strategies[platform] || spec.strategies.linux || [];
  for (const strat of list) {
    const mgrBin = resolveExecutable(strat.manager, options);
    if (mgrBin) {
      return {
        manager: strat.manager,
        managerResolved: mgrBin.path,
        args: [...strat.args],
        available: true,
      };
    }
  }
  if (list.length > 0) {
    return {
      manager: list[0].manager,
      managerResolved: null,
      args: [...list[0].args],
      available: false,
    };
  }
  return null;
}

function parseToolsArg(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new ToolInstallerError('INVALID_TOOLS', `Invalid --tools: expected "all" or CSV of [${SUPPORTED_TOOLS.join(', ')}]`, 2);
  }
  const parts = raw
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new ToolInstallerError('INVALID_TOOLS', `Invalid --tools: expected "all" or CSV of [${SUPPORTED_TOOLS.join(', ')}]`, 2);
  }
  if (parts.includes('all')) {
    return [...SUPPORTED_TOOLS];
  }
  const selected = [];
  const seen = new Set();
  for (const part of parts) {
    if (FORBIDDEN_KEYS.has(part) || !TOOL_NAME_RE.test(part) || !Object.prototype.hasOwnProperty.call(TOOL_CATALOG, part)) {
      throw new ToolInstallerError(
        'UNKNOWN_TOOL',
        `Unknown tool "${sanitizeBrief(part, 32)}": supported [${SUPPORTED_TOOLS.join(', ')}]`,
        2
      );
    }
    if (!seen.has(part)) {
      seen.add(part);
      selected.push(part);
    }
  }
  return selected;
}

function parseArgs(argv = []) {
  const opts = {
    tools: [...SUPPORTED_TOOLS],
    dryRun: false,
    enclave: false,
    checkOnly: false,
    upgrade: false,
    json: false,
    help: false,
    outPath: null,
    binDir: null,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (typeof tok !== 'string' || tok.includes('\0')) {
      throw new ToolInstallerError('INVALID_ARG', 'Refusing non-string or NUL-byte CLI argument', 2);
    }
    if (tok === '--help' || tok === '-h') {
      opts.help = true;
    } else if (tok === '--dry-run') {
      opts.dryRun = true;
    } else if (tok === '--enclave') {
      opts.enclave = true;
    } else if (tok === '--check' || tok === '--status') {
      opts.checkOnly = true;
    } else if (tok === '--upgrade') {
      opts.upgrade = true;
    } else if (tok === '--json') {
      opts.json = true;
    } else if (tok === '--tools') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw new ToolInstallerError('MISSING_VALUE', 'Missing value for --tools', 2);
      }
      opts.tools = parseToolsArg(next);
      i += 1;
    } else if (tok.startsWith('--tools=')) {
      opts.tools = parseToolsArg(tok.slice('--tools='.length));
    } else if (tok === '--out') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw new ToolInstallerError('MISSING_VALUE', 'Missing value for --out', 2);
      }
      opts.outPath = next;
      i += 1;
    } else if (tok.startsWith('--out=')) {
      opts.outPath = tok.slice('--out='.length);
    } else if (tok === '--bin-dir') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw new ToolInstallerError('MISSING_VALUE', 'Missing value for --bin-dir', 2);
      }
      opts.binDir = next;
      i += 1;
    } else if (tok.startsWith('--bin-dir=')) {
      opts.binDir = tok.slice('--bin-dir='.length);
    } else {
      throw new ToolInstallerError('UNKNOWN_FLAG', `Unknown option "${sanitizeBrief(tok, 48)}"`, 2);
    }
  }

  return opts;
}

function serializeBoundedJson(payload, maxBytes = MAX_SUMMARY_BYTES) {
  const limit = Math.max(256, Math.min(MAX_SUMMARY_BYTES, Math.floor(Number(maxBytes) || MAX_SUMMARY_BYTES)));
  const obj = payload && typeof payload === 'object' ? { ...payload } : { value: sanitizeBrief(String(payload)) };
  const encode = (candidate) => `${JSON.stringify(candidate)}\n`;

  let line = encode(obj);
  if (Buffer.byteLength(line, 'utf8') > limit) {
    obj.truncated = true;
    if (Array.isArray(obj.results) && obj.results.length > 0 && Buffer.byteLength(encode(obj), 'utf8') > limit) {
      const full = obj.results;
      let lo = 0;
      let hi = full.length;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        obj.results = full.slice(0, mid);
        if (Buffer.byteLength(encode(obj), 'utf8') <= limit) lo = mid;
        else hi = mid - 1;
      }
      obj.results = full.slice(0, lo);
    }
    line = encode(obj);
    if (Buffer.byteLength(line, 'utf8') > limit) {
      line = encode({ status: obj.status || 'error', truncated: true });
    }
  }
  return line;
}

function formatSafeRelPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath).split(path.sep).join('/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && !findSensitiveViolation(rel) && !hasPathDlpViolation(rel)) {
    return rel;
  }
  const base = path.basename(absPath).replace(/[^A-Za-z0-9._-]/g, '_') || 'tools-report.json';
  return findSensitiveViolation(base) || hasPathDlpViolation(base) ? 'redacted.json' : base;
}

/**
 * Executes EdgeLord optional tool installation / inspection with strict fail-closed invariants:
 * - Zero remote shell-pipe downloads or shell pipelines
 * - `shell: false` on every subprocess with scrubbed child env
 * - `lstatSync` symlink rejection on `--bin-dir` and `--out`
 * - `--enclave` refuses any network package-manager installation fail-closed
 */
function runInstallTools(options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const tools = Array.isArray(options.tools) ? options.tools : [...SUPPORTED_TOOLS];
  const dryRun = Boolean(options.dryRun);
  const checkOnly = Boolean(options.checkOnly);
  const upgrade = Boolean(options.upgrade);
  const enclave = isEnclaveActive(options, env);

  // Validate --bin-dir via lstatSync fail-closed before probing anything.
  let validatedBinDir = null;
  if (options.binDir !== undefined && options.binDir !== null && options.binDir !== '') {
    const checked = verifyPathNoSymlinkLstat(options.binDir, {
      label: '--bin-dir',
      cwd,
      mustExist: true,
      expectDir: true,
    });
    validatedBinDir = checked.resolved;
  }

  // Validate --out via lstatSync fail-closed before running any commands.
  let validatedOutPath = null;
  if (options.outPath !== undefined && options.outPath !== null && options.outPath !== '') {
    const checked = verifyPathNoSymlinkLstat(options.outPath, {
      label: '--out',
      cwd,
      rejectProtected: true,
    });
    if (checked.stat && checked.stat.isDirectory()) {
      throw new ToolInstallerError('INVALID_PATH', '--out path points to a directory', 2);
    }
    validatedOutPath = checked.resolved;
  }

  // Validate every requested tool id.
  const specs = tools.map((name) => {
    const norm = String(name || '').trim().toLowerCase();
    if (FORBIDDEN_KEYS.has(norm) || !Object.prototype.hasOwnProperty.call(TOOL_CATALOG, norm)) {
      throw new ToolInstallerError('UNKNOWN_TOOL', `Unknown tool "${sanitizeBrief(norm, 32)}"`, 2);
    }
    return TOOL_CATALOG[norm];
  });

  // In enclave mode, refuse live installation fail-closed (zero network / package-manager execution).
  // Allow read-only --check or --dry-run inspection offline.
  if (enclave && !dryRun && !checkOnly) {
    return {
      status: 'enclave-blocked',
      enclave: true,
      dryRun: false,
      checkOnly: false,
      upgrade,
      platform,
      shell: false,
      exitCode: 3,
      reason: 'Enclave mode active: outbound package-manager installation/upgrade is disabled; use --check or --dry-run offline.',
      results: specs.map((spec) => ({
        tool: spec.id,
        binary: spec.binary,
        status: 'enclave-blocked',
        installed: false,
      })),
    };
  }

  const probeOpts = { cwd, env, platform, binDir: validatedBinDir };
  const graphOwnership = resolveGraphOwnership(cwd, env);
  const results = [];
  let installedCount = 0;
  let missingCount = 0;
  let failedCount = 0;

  for (const spec of specs) {
    const probe = probeTool(spec, probeOpts);
    const strategy = selectInstallStrategy(spec, probeOpts);
    const isCrewGraph = spec.id === 'crew-graph';
    const versionInfo = isCrewGraph && probe.available
      ? evaluateCrewGraphVersion(probe.version, spec.minVersion)
      : (isCrewGraph ? { installedVersion: null, minVersion: spec.minVersion, outdated: false } : null);
    const effectiveStrategyArgs = strategy
      ? (upgrade && probe.available && strategy.manager === 'cargo' && !strategy.args.includes('--force')
          ? [...strategy.args.slice(0, -1), '--force', strategy.args[strategy.args.length - 1]]
          : [...strategy.args])
      : [];

    if (isCrewGraph && graphOwnership.ownedByFlashmob) {
      if (probe.available) installedCount += 1;
      const needsUpgradeHint = Boolean(versionInfo && (versionInfo.outdated || upgrade));
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'managed-by-crew-flashmob',
        installed: probe.available,
        ...(probe.available ? { version: probe.version } : {}),
        minVersion: versionInfo.minVersion,
        installedVersion: versionInfo.installedVersion,
        outdated: versionInfo.outdated,
        ...(needsUpgradeHint ? { upgradeHint: 'crew-flashmob graph upgrade' } : {}),
        managedBy: 'crew-flashmob',
        shell: false,
        reason: versionInfo.outdated
          ? `crew-graph ${versionInfo.installedVersion} is below minimum ${versionInfo.minVersion} and owned by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json); upgrade via crew-flashmob graph upgrade.`
          : `Graph tooling is owned by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json); delegate via ${graphOwnership.buildCommand}.`,
      });
      continue;
    }

    const prebuiltTarget = isCrewGraph
      ? getCrewGraphReleaseTarget(platform, options.arch || process.arch)
      : null;

    if (probe.available && (!upgrade || checkOnly)) {
      installedCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'installed',
        installed: true,
        version: probe.version,
        ...(versionInfo ? {
          minVersion: versionInfo.minVersion,
          installedVersion: versionInfo.installedVersion,
          outdated: versionInfo.outdated,
          ...(versionInfo.outdated ? { upgradeHint: 'node scripts/install-tools.js --tools crew-graph --upgrade' } : {}),
        } : {}),
        shell: false,
      });
      continue;
    }

    if (checkOnly) {
      missingCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'missing',
        installed: false,
        reason: probe.reason,
        ...(versionInfo ? { minVersion: versionInfo.minVersion, installedVersion: null, outdated: false } : {}),
        shell: false,
        ...(prebuiltTarget ? { plannedPrebuiltAsset: prebuiltTarget.asset } : {}),
        ...(strategy ? { plannedCommand: strategy.manager, plannedArgs: effectiveStrategyArgs } : {}),
      });
      continue;
    }

    if (dryRun) {
      if (probe.available) installedCount += 1;
      else missingCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: enclave ? 'enclave-dry-run' : 'dry-run',
        ...(upgrade && probe.available ? { action: 'upgrade' } : {}),
        installed: Boolean(probe.available),
        ...(probe.available ? { version: probe.version } : {}),
        ...(versionInfo ? {
          minVersion: versionInfo.minVersion,
          installedVersion: versionInfo.installedVersion,
          outdated: versionInfo.outdated,
          ...(versionInfo.outdated ? { upgradeHint: 'node scripts/install-tools.js --tools crew-graph --upgrade' } : {}),
        } : {}),
        shell: false,
        managerAvailable: Boolean(strategy && strategy.available),
        ...(prebuiltTarget ? { plannedPrebuiltAsset: prebuiltTarget.asset, plannedReleaseUrl: prebuiltTarget.url } : {}),
        ...(strategy ? { plannedCommand: strategy.manager, plannedArgs: effectiveStrategyArgs } : {}),
      });
      continue;
    }

    if (isCrewGraph) {
      const prebuiltRes = installCrewGraphPrebuilt({
        platform,
        arch: options.arch || process.arch,
        env,
        binDir: validatedBinDir,
        fetchPrebuiltRelease: options.fetchPrebuiltRelease,
      });
      if (prebuiltRes.ok) {
        const postPrebuilt = probeTool(spec, {
          ...probeOpts,
          binDir: validatedBinDir || path.dirname(prebuiltRes.destPath),
        });
        const postVersionInfo = postPrebuilt.available
          ? evaluateCrewGraphVersion(postPrebuilt.version, spec.minVersion)
          : { installedVersion: null, minVersion: spec.minVersion, outdated: false };
        installedCount += 1;
        results.push({
          tool: spec.id,
          binary: spec.binary,
          status: 'installed',
          installed: true,
          version: postPrebuilt.available ? postPrebuilt.version : 'prebuilt-verified',
          minVersion: postVersionInfo.minVersion,
          installedVersion: postVersionInfo.installedVersion,
          outdated: postVersionInfo.outdated,
          manager: 'github-release-sha256',
          asset: prebuiltRes.asset,
          sha256: prebuiltRes.sha256,
          shell: false,
        });
        continue;
      }
      if (!prebuiltRes.fallbackAllowed) {
        failedCount += 1;
        results.push({
          tool: spec.id,
          binary: spec.binary,
          status: prebuiltRes.status || 'install-failed',
          installed: false,
          manager: 'github-release-sha256',
          shell: false,
          reason: prebuiltRes.reason || 'Prebuilt SHA-256 verification failed',
        });
        continue;
      }
    }

    if (!strategy || !strategy.available || !strategy.managerResolved) {
      failedCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'manager-missing',
        installed: false,
        shell: false,
        reason: strategy
          ? `Package manager "${strategy.manager}" not found on PATH`
          : `No package manager strategy available on ${platform}`,
      });
      continue;
    }

    // Execute package manager directly with shell: false and scrubbed child env.
    const execRes = runDirectSubprocess(strategy.managerResolved, effectiveStrategyArgs, {
      cwd,
      env,
      timeoutMs: INSTALL_TIMEOUT_MS,
    });
    if (execRes.error || execRes.exitCode !== 0) {
      failedCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'install-failed',
        installed: false,
        shell: false,
        manager: strategy.manager,
        exitCode: execRes.exitCode,
        reason: sanitizeBrief(execRes.error || execRes.stderr || `exit ${execRes.exitCode}`, 160),
      });
      continue;
    }

    const postProbe = probeTool(spec, probeOpts);
    if (postProbe.available) {
      installedCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'installed',
        installed: true,
        version: postProbe.version,
        manager: strategy.manager,
        shell: false,
      });
    } else {
      failedCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'verify-failed',
        installed: false,
        manager: strategy.manager,
        shell: false,
        reason: postProbe.reason || 'Binary not detected after installation',
      });
    }
  }

  let status = 'ok';
  let exitCode = 0;
  if (dryRun) {
    status = enclave ? 'enclave-dry-run' : 'dry-run';
    exitCode = 0;
  } else if (checkOnly) {
    status = missingCount === 0 ? 'all-installed' : 'missing-tools';
    exitCode = 0;
  } else if (failedCount > 0) {
    status = 'failed';
    exitCode = 1;
  }

  const report = {
    status,
    enclave,
    dryRun,
    checkOnly,
    platform,
    shell: false,
    installedCount,
    missingCount,
    failedCount,
    results,
  };

  if (validatedOutPath && !dryRun) {
    const serializedOut = JSON.stringify(report, null, 2) + '\n';
    writeAtomicNoFollow(validatedOutPath, serializedOut, 'install-tools report', 0o600);
    report.outPath = formatSafeRelPath(validatedOutPath, cwd);
  }

  return { ...report, exitCode };
}

function formatHelpText() {
  return [
    'EdgeLord Optional Local Tool Installer (zero remote shell-pipe downloads, shell: false, enclave-safe)',
    '',
    'Usage:',
    '  node scripts/install-tools.js [--tools <all|csv>] [--dry-run] [--check] [--upgrade] [--enclave] [--bin-dir <dir>] [--out <path>] [--json]',
    '',
    `Supported tools: ${SUPPORTED_TOOLS.join(', ')}`,
    '',
    'Options:',
    '  --tools <all|csv>   Tools to inspect or install (default: all)',
    '  --dry-run           Preview package-manager commands without executing or writing',
    '  --check, --status   Check local availability & minimum versions offline without installing',
    '  --upgrade           Upgrade installed tools (e.g., crew-graph < 0.4.0); blocked under --enclave',
    '  --enclave           Enforce air-gapped enclave mode (blocks all network installs/upgrades)',
    '  --bin-dir <dir>     Optional trusted local bin directory (lstatSync fail-closed)',
    '  --out <path>        Write JSON report atomically (O_NOFOLLOW; skipped on --dry-run)',
    '  --json              Emit bounded (<= 8192 B) sanitized JSON summary',
    '  -h, --help          Show this help message',
    '',
  ].join('\n');
}

function formatHumanReport(report) {
  const lines = [
    `EdgeLord Tool Installer [${report.status}] (platform=${report.platform}, shell=false, enclave=${report.enclave})`,
  ];
  if (report.reason) lines.push(`  Note: ${report.reason}`);
  for (const r of report.results || []) {
    const baseDetail = r.version
      ? `v=${r.version}`
      : r.plannedCommand
        ? `plan: ${r.plannedCommand} ${(r.plannedArgs || []).join(' ')}`
        : r.reason || '';
    const outdatedNote = r.outdated && r.upgradeHint
      ? ` (outdated < ${r.minVersion}; run: ${r.upgradeHint})`
      : '';
    const detail = `${baseDetail}${outdatedNote}`;
    lines.push(`  - ${r.tool} (${r.binary}): ${r.status}${detail ? ` — ${detail}` : ''}`);
  }
  return lines.join('\n') + '\n';
}

function runCli(argv = [], options = {}) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    const errPayload = {
      status: 'error',
      code: err.code || 'USAGE_ERROR',
      error: sanitizeBrief(err.message || String(err), 200),
    };
    return {
      exitCode: typeof err.exitCode === 'number' ? err.exitCode : 2,
      stdout: '',
      stderr: serializeBoundedJson(errPayload),
      report: null,
    };
  }

  if (opts.help) {
    if (opts.json) {
      const helpPayload = {
        status: 'help',
        supportedTools: SUPPORTED_TOOLS,
        shell: false,
        maxOutputBytes: MAX_SUMMARY_BYTES,
      };
      return { exitCode: 0, stdout: serializeBoundedJson(helpPayload), stderr: '', report: helpPayload };
    }
    return { exitCode: 0, stdout: formatHelpText(), stderr: '', report: null };
  }

  try {
    const res = runInstallTools({
      ...opts,
      cwd: options.cwd,
      env: options.env,
      platform: options.platform,
    });
    const { exitCode, ...publicReport } = res;
    const out = opts.json ? serializeBoundedJson(publicReport) : formatHumanReport(publicReport);
    return { exitCode, stdout: out, stderr: '', report: publicReport };
  } catch (err) {
    const errPayload = {
      status: 'error',
      code: err.code || 'INSTALL_ERROR',
      error: sanitizeBrief(err.message || String(err), 200),
    };
    return {
      exitCode: typeof err.exitCode === 'number' ? err.exitCode : 2,
      stdout: '',
      stderr: serializeBoundedJson(errPayload),
      report: null,
    };
  }
}

module.exports = {
  TOOL_CATALOG,
  SUPPORTED_TOOLS,
  MANAGER_VERSION_ARGS,
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_RELEASE_BASE_URL,
  CREW_GRAPH_RELEASE_TARGETS,
  ToolInstallerError,
  parseSemver,
  compareSemver,
  evaluateCrewGraphVersion,
  isEnclaveActive,
  verifyPathNoSymlinkLstat,
  resolveExecutable,
  getCrewGraphReleaseTarget,
  parseSha256Sums,
  verifyBufferSha256,
  extractTarGzSingleBinary,
  installCrewGraphPrebuilt,
  selectInstallStrategy,
  parseToolsArg,
  parseArgs,
  serializeBoundedJson,
  runInstallTools,
  runCli,
};

if (require.main === module) {
  const result = runCli(process.argv.slice(2), {
    cwd: process.cwd(),
    env: process.env,
  });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exit(result.exitCode);
}
