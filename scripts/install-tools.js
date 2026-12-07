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

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  assertNotProtectedOutputPath,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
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
const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const TOOL_NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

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
  return null;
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
      platform,
      shell: false,
      exitCode: 3,
      reason: 'Enclave mode active: outbound package-manager installation is disabled; use --check or --dry-run offline.',
      results: specs.map((spec) => ({
        tool: spec.id,
        binary: spec.binary,
        status: 'enclave-blocked',
        installed: false,
      })),
    };
  }

  const probeOpts = { cwd, env, platform, binDir: validatedBinDir };
  const results = [];
  let installedCount = 0;
  let missingCount = 0;
  let failedCount = 0;

  for (const spec of specs) {
    const probe = probeTool(spec, probeOpts);
    const strategy = selectInstallStrategy(spec, probeOpts);

    if (probe.available) {
      installedCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: 'installed',
        installed: true,
        version: probe.version,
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
        shell: false,
        ...(strategy ? { plannedCommand: strategy.manager, plannedArgs: strategy.args } : {}),
      });
      continue;
    }

    if (dryRun) {
      missingCount += 1;
      results.push({
        tool: spec.id,
        binary: spec.binary,
        status: enclave ? 'enclave-dry-run' : 'dry-run',
        installed: false,
        shell: false,
        managerAvailable: Boolean(strategy && strategy.available),
        ...(strategy ? { plannedCommand: strategy.manager, plannedArgs: strategy.args } : {}),
      });
      continue;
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
    const execRes = runDirectSubprocess(strategy.managerResolved, strategy.args, {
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
    '  node scripts/install-tools.js [--tools <all|csv>] [--dry-run] [--check] [--enclave] [--bin-dir <dir>] [--out <path>] [--json]',
    '',
    `Supported tools: ${SUPPORTED_TOOLS.join(', ')}`,
    '',
    'Options:',
    '  --tools <all|csv>   Tools to inspect or install (default: all)',
    '  --dry-run           Preview package-manager commands without executing or writing',
    '  --check, --status   Check local availability without installing anything',
    '  --enclave           Enforce air-gapped enclave mode (blocks all network installs)',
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
    const detail = r.version
      ? `v=${r.version}`
      : r.plannedCommand
        ? `plan: ${r.plannedCommand} ${(r.plannedArgs || []).join(' ')}`
        : r.reason || '';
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
  ToolInstallerError,
  isEnclaveActive,
  verifyPathNoSymlinkLstat,
  resolveExecutable,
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
