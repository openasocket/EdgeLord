'use strict';
/**
 * Zero-dependency, zero-token daily (24-hour) solo auto-update checker &
 * CLI-harness updater for EdgeLord.
 *
 * Contract & safety invariants:
 * - Defers cleanly to CrewFlashMob (`status: "deferred_to_flashmob"`) whenever
 *   `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists AND CrewFlashMob
 *   auto-update is enabled with persona updates on (`$CREW_CONFIG_DIR/auto-update.json`
 *   does not disable `enabled` or `updatePersonas`), preventing duplicate checks/races.
 * - Persists state atomically (`0o600`, symlink fail-closed via `lstatSync`) in
 *   `$CREW_CONFIG_DIR/auto-update/edgelord.json` with an exclusive `wx` lockfile
 *   (`edgelord.lock`, 5-minute stale guard).
 * - Default cadence: every 24 hours (`DEFAULT_INTERVAL_HOURS = 24`, configurable `1..168`h;
 *   disableable via `CREW_AUTO_UPDATE=0`, `EDGELORD_AUTO_UPDATE=0`, or persisted config).
 * - Fast (< 1 ms) non-blocking trigger (`maybeSpawnBackgroundUpdateCheck`) spawns a
 *   detached, unref'd background updater ONLY when >= intervalHours elapsed, inside a
 *   CLI harness (never inside Crew Desktop `CREW_APP=1`), not in test context, and not
 *   under `CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`. Emits 0 stdout bytes in background mode.
 * - Safe HTTPS (`https:` only, 5s timeout, <= 256 KiB response body, strict semver tag)
 *   and hardened git (`core.hooksPath=/dev/null`, `core.fsmonitor=false`,
 *   `core.symlinks=false`, `protocol.file.allow=never`, `shell: false`). Never overwrites
 *   a dirty local git worktree (reports `update_available` safely instead).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeAtomicNoFollow,
  resolveCrewConfigDir,
} = require('./fs-safe');
const { detectHarness } = require('../hooks/ensemble');

const HARNESS_ALIAS_MAP = new Map([
  ['claude-code', 'claude'],
  ['claudecode', 'claude'],
  ['openai-codex', 'codex'],
  ['grok-cli', 'grok'],
  ['agy', 'antigravity'],
  ['antigravity-cli', 'antigravity'],
  ['cursor-agent', 'cursor'],
  ['github-copilot', 'copilot'],
  ['gemini-cli', 'gemini'],
  ['omp', 'pi'],
  ['oh-my-pi', 'pi'],
  ['kilo', 'opencode'],
  ['kilocode', 'opencode'],
  ['crew-app', 'crew'],
]);

const ROOT = path.resolve(__dirname, '..');
const WORKER_SCRIPT_PATH = __filename;

const PERSONA_ID = 'edgelord';
const AUTO_UPDATE_SCHEMA_VERSION = 1;
const DEFAULT_INTERVAL_HOURS = 24;
const MIN_INTERVAL_HOURS = 1;
const MAX_INTERVAL_HOURS = 168;
const MAX_STATE_FILE_BYTES = 16 * 1024;
const MAX_GITHUB_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS = 5000;
const DEFAULT_GIT_TIMEOUT_MS = 20000;
const DEFAULT_INSTALL_TIMEOUT_MS = 45000;
const LOCK_STALE_MS = 5 * 60 * 1000;
const MAX_AUTO_UPDATE_CLI_BYTES = 8192;

const REPO_SLUG = 'openasocket/EdgeLord';
const REPO_GIT_URL = `https://github.com/${REPO_SLUG}.git`;
const GITHUB_LATEST_RELEASE_URL = `https://api.github.com/repos/${REPO_SLUG}/releases/latest`;

const CLI_HARNESS_IDS = Object.freeze(
  new Set([
    'claude',
    'codex',
    'antigravity',
    'grok',
    'gemini',
    'copilot',
    'pi',
    'opencode',
    'cursor',
  ])
);

const HARDENED_GIT_FLAGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.symlinks=false',
  '-c', 'protocol.file.allow=never',
]);

const VALID_SEMVER_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

const EXTRA_HARNESS_PROBES = Object.freeze([
  {
    host: 'antigravity',
    vars: ['ANTIGRAVITY_SESSION_ID', 'ANTIGRAVITY_CONVERSATION_ID', 'AGY_CONFIG_DIR'],
  },
  { host: 'grok', vars: ['GROK_LEADER_SOCKET'] },
  { host: 'cursor', vars: ['CURSOR_AGENT'] },
  { host: 'gemini', vars: ['GEMINI_EXTENSION_DIR'] },
  { host: 'opencode', vars: ['OPENCODE'] },
  { host: 'pi', vars: ['PI_CODING_AGENT'] },
]);

function normalizeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const match = VALID_SEMVER_RE.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const pre = match[4] ? `-${match[4]}` : '';
  return `${major}.${minor}.${patch}${pre}`;
}

function parseSemverParts(raw) {
  const norm = normalizeSemver(raw);
  if (!norm) return null;
  const match = VALID_SEMVER_RE.exec(norm);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  };
}

/**
 * Compare two semver strings (`a` vs `b`).
 * Returns 1 if a > b, -1 if a < b, 0 if equal, or null if either is invalid.
 */
function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (pa.prerelease === pb.prerelease) return 0;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

function readManifestVersionSafe(rootDir, fileName) {
  try {
    const resolvedRoot = path.resolve(rootDir);
    const targetPath = path.join(resolvedRoot, fileName);
    assertNoAncestorSymlinks(targetPath, fileName, resolvedRoot);
    const raw = readRegularFileBounded(targetPath, 65536, fileName, resolvedRoot);
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    return normalizeSemver(parsed.version);
  } catch {
    return null;
  }
}

function readInstalledVersion(rootDir = ROOT) {
  return readManifestVersionSafe(rootDir, 'package.json') || readManifestVersionSafe(rootDir, 'crew-persona.json') || '0.0.0';
}

function parseIntervalHours(raw, fallback = DEFAULT_INTERVAL_HOURS) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  if (typeof raw === 'boolean') {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_INTERVAL_HOURS || n > MAX_INTERVAL_HOURS) {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  return n;
}

function parseEnvBool(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return null;
}

function isEnclaveOrNoNetwork(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_ENCLAVE) === true ||
    parseEnvBool(safeEnv.CREW_NO_NETWORK) === true
  );
}

function isAutoUpdateKilledByEnv(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_AUTO_UPDATE) === false ||
    parseEnvBool(safeEnv.EDGELORD_AUTO_UPDATE) === false
  );
}

function normalizeHarnessId(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().toLowerCase().replace(/[_\s]+/g, '-');
  if (!cleaned || cleaned === 'auto') return null;
  return HARNESS_ALIAS_MAP.get(cleaned) || cleaned;
}

function isRunningInCliHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  // Crew Desktop (`CREW_APP=1`) must NEVER run solo CLI auto-updates
  if (safeEnv.CREW_APP && String(safeEnv.CREW_APP).trim() !== '' && parseEnvBool(safeEnv.CREW_APP) !== false) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_APP' };
  }
  if (safeEnv.CREW_RUN_ID && String(safeEnv.CREW_RUN_ID).trim() !== '') {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_RUN_ID' };
  }

  const explicit = normalizeHarnessId(explicitHarness);
  if (explicit) {
    return {
      isCliHarness: CLI_HARNESS_IDS.has(explicit),
      harness: explicit,
      source: 'explicit',
    };
  }

  const detected = detectHarness(safeEnv);
  if (detected) {
    const normalized = normalizeHarnessId(detected) || String(detected).toLowerCase();
    return {
      isCliHarness: CLI_HARNESS_IDS.has(normalized),
      harness: normalized,
      source: safeEnv.CREW_HARNESS ? 'env:CREW_HARNESS' : 'env',
    };
  }

  for (const probe of EXTRA_HARNESS_PROBES) {
    for (const varName of probe.vars) {
      if (safeEnv[varName] !== undefined && String(safeEnv[varName]).trim() !== '') {
        return {
          isCliHarness: CLI_HARNESS_IDS.has(probe.host),
          harness: probe.host,
          source: `env:${varName}`,
        };
      }
    }
  }

  return { isCliHarness: false, harness: 'unknown', source: 'none' };
}

function resolveAutoUpdatePaths(env = process.env) {
  const cfgDir = resolveCrewConfigDir(env);
  const autoUpdateDir = path.join(cfgDir, 'auto-update');
  return {
    cfgDir,
    autoUpdateDir,
    statePath: path.join(autoUpdateDir, `${PERSONA_ID}.json`),
    lockPath: path.join(autoUpdateDir, `${PERSONA_ID}.lock`),
    flashmobRegistryPath: path.join(cfgDir, 'registry', 'personas', 'flashmob.json'),
    flashmobAutoUpdatePath: path.join(cfgDir, 'auto-update.json'),
  };
}

function sanitizeShortText(raw, maxLen = 160) {
  if (raw === undefined || raw === null) return null;
  const cleaned = String(raw).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1)}…`;
}

function isSymlinkRejectionError(err) {
  return Boolean(err && typeof err.message === 'string' && /Refusing symlink/i.test(err.message));
}

/**
 * Check whether CrewFlashMob is installed AND actively manages persona auto-updates.
 *
 * Returns `{ deferred: true, ... }` when:
 *   1. `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists as a regular non-symlink file, AND
 *   2. `CREW_AUTO_UPDATE_PERSONAS` is not explicitly disabled via env, AND
 *   3. `$CREW_CONFIG_DIR/auto-update.json` does not set `enabled: false` or `updatePersonas: false`.
 */
function isCrewFlashMobManagingUpdates(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const { cfgDir, flashmobRegistryPath, flashmobAutoUpdatePath } = resolveAutoUpdatePaths(safeEnv);

  try {
    assertNoAncestorSymlinks(flashmobRegistryPath, 'flashmob registry', cfgDir);
    const regSt = assertNotSymlinkIfExists(flashmobRegistryPath, 'flashmob registry');
    if (!regSt || !regSt.isFile()) {
      return { deferred: false, flashmobInstalled: false, reason: 'flashmob_absent' };
    }
  } catch {
    return { deferred: false, flashmobInstalled: false, reason: 'flashmob_registry_unreadable' };
  }

  if (parseEnvBool(safeEnv.CREW_AUTO_UPDATE_PERSONAS) === false) {
    return { deferred: false, flashmobInstalled: true, reason: 'flashmob_personas_disabled_env' };
  }

  try {
    assertNoAncestorSymlinks(flashmobAutoUpdatePath, 'flashmob auto-update config', cfgDir);
    const cfgSt = assertNotSymlinkIfExists(flashmobAutoUpdatePath, 'flashmob auto-update config');
    if (cfgSt && cfgSt.isFile() && cfgSt.size > 0 && cfgSt.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(
        flashmobAutoUpdatePath,
        MAX_STATE_FILE_BYTES,
        'flashmob auto-update config',
        cfgDir
      );
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (parsed.enabled === false) {
          return { deferred: false, flashmobInstalled: true, reason: 'flashmob_disabled' };
        }
        if (parsed.updatePersonas === false) {
          return { deferred: false, flashmobInstalled: true, reason: 'flashmob_personas_disabled' };
        }
      }
    }
  } catch {
    // Missing/unreadable auto-update.json falls back to CrewFlashMob defaults (enabled: true, updatePersonas: true)
  }

  return { deferred: true, flashmobInstalled: true, reason: 'deferred_to_flashmob' };
}

function defaultAutoUpdateState(rootDir = ROOT) {
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: true,
    intervalHours: DEFAULT_INTERVAL_HOURS,
    installedVersion: readInstalledVersion(rootDir),
    latestVersion: null,
    lastCheckedAt: null,
    lastCheckStatus: 'idle',
    lastUpdatedAt: null,
    lastUpdatedFrom: null,
    lastHarness: null,
    lastError: null,
    sourceRepo: REPO_SLUG,
  };
}

function readAutoUpdateState(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const defaults = defaultAutoUpdateState(rootDir);
  const { cfgDir, statePath } = resolveAutoUpdatePaths(env);

  let merged = { ...defaults };
  try {
    assertNoAncestorSymlinks(statePath, 'edgelord auto-update state', cfgDir);
    const st = assertNotSymlinkIfExists(statePath, 'edgelord auto-update state');
    if (st && st.isFile() && st.size > 0 && st.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(statePath, MAX_STATE_FILE_BYTES, 'edgelord auto-update state', cfgDir);
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const intervalHours =
          Number.isInteger(parsed.intervalHours) &&
          parsed.intervalHours >= MIN_INTERVAL_HOURS &&
          parsed.intervalHours <= MAX_INTERVAL_HOURS
            ? parsed.intervalHours
            : DEFAULT_INTERVAL_HOURS;
        merged = {
          ...defaults,
          enabled: typeof parsed.enabled === 'boolean' ? parsed.enabled : defaults.enabled,
          intervalHours,
          installedVersion: defaults.installedVersion,
          latestVersion: normalizeSemver(parsed.latestVersion),
          lastCheckedAt:
            typeof parsed.lastCheckedAt === 'string' && parsed.lastCheckedAt.trim()
              ? parsed.lastCheckedAt.trim()
              : null,
          lastCheckStatus:
            typeof parsed.lastCheckStatus === 'string' && parsed.lastCheckStatus.trim()
              ? sanitizeShortText(parsed.lastCheckStatus, 40)
              : 'idle',
          lastUpdatedAt:
            typeof parsed.lastUpdatedAt === 'string' && parsed.lastUpdatedAt.trim()
              ? parsed.lastUpdatedAt.trim()
              : null,
          lastUpdatedFrom: normalizeSemver(parsed.lastUpdatedFrom),
          lastHarness:
            typeof parsed.lastHarness === 'string' && parsed.lastHarness.trim()
              ? sanitizeShortText(parsed.lastHarness, 32)
              : null,
          lastError: sanitizeShortText(parsed.lastError, 160),
        };
      }
    }
  } catch (err) {
    if (isSymlinkRejectionError(err)) {
      if (opts.strict) throw err;
      merged = {
        ...defaults,
        enabled: false,
        lastCheckStatus: 'symlink_rejected',
        lastError: sanitizeShortText(err.message, 160),
      };
    }
    // Otherwise fail open to safe defaults if state file is absent or corrupt JSON
  }

  if (!opts.ignoreEnvOverrides && isAutoUpdateKilledByEnv(env)) {
    merged.enabled = false;
  }

  return merged;
}

function writeAutoUpdateState(nextState, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const { cfgDir, autoUpdateDir, statePath } = resolveAutoUpdatePaths(env);

  assertNoAncestorSymlinks(autoUpdateDir, 'edgelord auto-update dir', cfgDir);
  fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
  assertNoAncestorSymlinks(statePath, 'edgelord auto-update state', cfgDir);
  assertNotSymlinkIfExists(statePath, 'edgelord auto-update state');

  const defaults = defaultAutoUpdateState(rootDir);
  const src = nextState && typeof nextState === 'object' ? nextState : {};
  const payload = {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: typeof src.enabled === 'boolean' ? src.enabled : defaults.enabled,
    intervalHours: parseIntervalHours(src.intervalHours, defaults.intervalHours),
    installedVersion: normalizeSemver(src.installedVersion) || defaults.installedVersion,
    latestVersion: normalizeSemver(src.latestVersion),
    lastCheckedAt:
      typeof src.lastCheckedAt === 'string' && src.lastCheckedAt.trim()
        ? src.lastCheckedAt.trim()
        : null,
    lastCheckStatus: sanitizeShortText(src.lastCheckStatus, 40) || 'idle',
    lastUpdatedAt:
      typeof src.lastUpdatedAt === 'string' && src.lastUpdatedAt.trim()
        ? src.lastUpdatedAt.trim()
        : null,
    lastUpdatedFrom: normalizeSemver(src.lastUpdatedFrom),
    lastHarness: sanitizeShortText(src.lastHarness, 32),
    lastError: sanitizeShortText(src.lastError, 160),
    sourceRepo: REPO_SLUG,
  };

  writeAtomicNoFollow(
    statePath,
    `${JSON.stringify(payload, null, 2)}\n`,
    'edgelord auto-update state',
    0o600,
    cfgDir
  );
  return payload;
}

function updateAutoUpdateConfig(patch = {}, options = {}) {
  const current = readAutoUpdateState({ ...(options || {}), strict: true, ignoreEnvOverrides: true });
  const next = { ...current };
  if (patch.toggle === true) {
    next.enabled = !current.enabled;
  } else if (typeof patch.enabled === 'boolean') {
    next.enabled = patch.enabled;
  }
  if (patch.intervalHours !== undefined) {
    next.intervalHours = parseIntervalHours(patch.intervalHours, current.intervalHours);
  }
  return writeAutoUpdateState(next, options);
}

function isUpdateCheckDue(state, nowMs = Date.now()) {
  const s = state && typeof state === 'object' ? state : defaultAutoUpdateState();
  const intervalHours =
    Number.isInteger(s.intervalHours) &&
    s.intervalHours >= MIN_INTERVAL_HOURS &&
    s.intervalHours <= MAX_INTERVAL_HOURS
      ? s.intervalHours
      : DEFAULT_INTERVAL_HOURS;
  const intervalMs = intervalHours * 60 * 60 * 1000;

  if (!s.enabled) {
    return { due: false, reason: 'disabled', intervalMs, nextCheckAt: null };
  }
  if (!s.lastCheckedAt) {
    return { due: true, reason: 'never_checked', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const lastMs = Date.parse(s.lastCheckedAt);
  if (!Number.isFinite(lastMs)) {
    return { due: true, reason: 'invalid_timestamp', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const nextMs = lastMs + intervalMs;
  if (nowMs >= nextMs) {
    return { due: true, reason: 'interval_elapsed', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
  }
  return { due: false, reason: 'not_due', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
}

function sameFileIdentity(a, b) {
  if (!a || !b) return false;
  if (a.ino !== 0 && b.ino !== 0) {
    return a.dev === b.dev && a.ino === b.ino;
  }
  return a.mtimeMs === b.mtimeMs && a.size === b.size;
}

function tryAcquireUpdateLock(lockPath, cfgDir, nowMs = Date.now()) {
  try {
    const lockDir = path.dirname(path.resolve(lockPath));
    assertNoAncestorSymlinks(lockDir, 'edgelord auto-update dir', cfgDir);
    fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    assertNoAncestorSymlinks(lockPath, 'edgelord auto-update lock', cfgDir);
    const existing = assertNotSymlinkIfExists(lockPath, 'edgelord auto-update lock');
    if (existing) {
      if (!existing.isFile()) return null;
      const ageMs = nowMs - existing.mtimeMs;
      if (ageMs < LOCK_STALE_MS) {
        return null;
      }
      try {
        const recheck = assertNotSymlinkIfExists(lockPath, 'edgelord auto-update lock');
        if (recheck && recheck.isFile() && sameFileIdentity(recheck, existing)) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        return null;
      }
    }

    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(lockPath, flags, 0o600);
    let ownerStat = null;
    try {
      if (process.platform !== 'win32') {
        fs.fchmodSync(fd, 0o600);
      }
      const token = crypto.randomBytes(12).toString('hex');
      fs.writeSync(
        fd,
        JSON.stringify({ pid: process.pid, token, startedAt: new Date(nowMs).toISOString() }) + '\n'
      );
      ownerStat = fs.fstatSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    let released = false;
    return () => {
      if (released) return;
      released = true;
      try {
        const st = fs.lstatSync(lockPath);
        if (!st.isSymbolicLink() && st.isFile() && sameFileIdentity(st, ownerStat)) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        // Ignore cleanup races
      }
    };
  } catch {
    return null;
  }
}

function fetchJsonHttps(
  urlString,
  { timeoutMs = DEFAULT_HTTP_TIMEOUT_MS, userAgent = 'edgelord' } = {},
  redirectsLeft = 3
) {
  return new Promise((resolve, reject) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid URL: ${err.message}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing non-HTTPS update check URL'));
      return;
    }
    if (parsedUrl.username || parsedUrl.password) {
      reject(new Error('Refusing credentialed update check URL'));
      return;
    }

    const req = https.get(
      parsedUrl,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        if (
          (status === 301 || status === 302 || status === 307 || status === 308) &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsedUrl).toString();
          } catch (err) {
            reject(new Error(`Invalid redirect URL: ${err.message}`));
            return;
          }
          fetchJsonHttps(nextUrl, { timeoutMs, userAgent }, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          reject(new Error(`HTTP ${status} from release check`));
          return;
        }
        const chunks = [];
        let total = 0;
        let overflowed = false;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_GITHUB_RESPONSE_BYTES) {
            overflowed = true;
            req.destroy(new Error('Release metadata exceeded 256 KiB cap'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (overflowed) return;
          try {
            const text = Buffer.concat(chunks, total).toString('utf8');
            resolve(JSON.parse(text));
          } catch (err) {
            reject(new Error(`Invalid release JSON: ${err.message}`));
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Release check timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
}

function fetchLatestVersionViaGitTags({ env = process.env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS, repoGitUrl = REPO_GIT_URL } = {}) {
  const res = spawnSync(
    'git',
    [...HARDENED_GIT_FLAGS, 'ls-remote', '--tags', '--refs', repoGitUrl, 'v*'],
    {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 256 * 1024,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  if (!res || res.error || res.status !== 0 || typeof res.stdout !== 'string') {
    return null;
  }
  let best = null;
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf('refs/tags/');
    if (idx < 0) continue;
    const tag = line.slice(idx + 'refs/tags/'.length).trim();
    const ver = normalizeSemver(tag);
    if (!ver) continue;
    if (ver.includes('-')) continue;
    if (!best || compareSemver(ver, best) > 0) {
      best = ver;
    }
  }
  return best;
}

async function fetchLatestReleaseVersion(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const installedVersion = opts.installedVersion || readInstalledVersion(opts.rootDir || ROOT);
  const timeoutMs =
    Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_HTTP_TIMEOUT_MS;

  try {
    const body = await fetchJsonHttps(opts.releaseUrl || GITHUB_LATEST_RELEASE_URL, {
      timeoutMs,
      userAgent: `edgelord/${installedVersion}`,
    });
    const ver = normalizeSemver(body && (body.tag_name || body.name));
    if (ver && !ver.includes('-')) {
      return { ok: true, version: ver, source: 'github-releases' };
    }
  } catch (httpErr) {
    const gitVer = fetchLatestVersionViaGitTags({
      env: opts.env || process.env,
      timeoutMs: Math.max(timeoutMs, 10000),
      repoGitUrl: opts.repoGitUrl || REPO_GIT_URL,
    });
    if (gitVer) {
      return { ok: true, version: gitVer, source: 'git-tags' };
    }
    return {
      ok: false,
      version: null,
      error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
    };
  }
  return { ok: false, version: null, error: 'Latest release did not contain a valid semver tag' };
}

function runGitSync(args, { cwd, env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS } = {}) {
  const res = spawnSync('git', [...HARDENED_GIT_FLAGS, ...args], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 512 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function runInstallAllScript(
  installScriptPath,
  { cwd, env, harness = null, timeoutMs = DEFAULT_INSTALL_TIMEOUT_MS } = {}
) {
  const resolvedRoot = path.resolve(cwd || path.dirname(path.dirname(installScriptPath)));
  try {
    assertNoAncestorSymlinks(installScriptPath, 'install-all.js', resolvedRoot);
    const st = assertNotSymlinkIfExists(installScriptPath, 'install-all.js');
    if (!st || !st.isFile()) {
      return { ok: false, status: 1, stdout: '', stderr: 'scripts/install-all.js not found' };
    }
  } catch (err) {
    return {
      ok: false,
      status: 1,
      stdout: '',
      stderr: err && err.message ? err.message : String(err),
    };
  }

  const args = [installScriptPath, '--no-pull'];
  const normalizedHarness = normalizeHarnessId(harness);
  if (normalizedHarness && CLI_HARNESS_IDS.has(normalizedHarness)) {
    args.push('--harness', normalizedHarness);
  }

  const res = spawnSync(process.execPath, args, {
    cwd: resolvedRoot,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function verifyClonedManifestVersion(cloneDir, expectedVersion) {
  const pkgVer = readManifestVersionSafe(cloneDir, 'package.json');
  const personaVer = readManifestVersionSafe(cloneDir, 'crew-persona.json');
  if (pkgVer !== expectedVersion) {
    return {
      ok: false,
      installedVersion: pkgVer || '0.0.0',
      error: `Cloned tag v${expectedVersion} package.json mismatch (${pkgVer || 'missing'})`,
    };
  }
  if (personaVer && personaVer !== expectedVersion) {
    return {
      ok: false,
      installedVersion: personaVer,
      error: `Cloned tag v${expectedVersion} crew-persona.json mismatch (${personaVer})`,
    };
  }
  return { ok: true, installedVersion: pkgVer };
}

function applyEdgelordUpdate({
  latestVersion,
  rootDir = ROOT,
  env = process.env,
  harness = null,
  repoGitUrl = REPO_GIT_URL,
  gitRunner = runGitSync,
  installRunner = runInstallAllScript,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  let hasGitDir = false;
  try {
    const gitSt = assertNotSymlinkIfExists(path.join(resolvedRoot, '.git'), '.git');
    hasGitDir = Boolean(gitSt);
  } catch {
    hasGitDir = false;
  }

  // Strategy 1: In-place fast-forward update when running from a local git checkout
  if (hasGitDir) {
    const branchRes = gitRunner(['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: 3000,
    });
    const statusRes = gitRunner(['status', '--porcelain'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: 3000,
    });
    const remotesRes = gitRunner(['remote'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: 3000,
    });
    const remotes = remotesRes.ok
      ? remotesRes.stdout
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

    // Never overwrite a dirty local git worktree (on main or any working branch)
    if (!statusRes.ok || statusRes.stdout.trim() !== '') {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout has uncommitted changes; skipping automatic update',
      };
    }

    if (branchRes.ok && branchRes.stdout.trim() === 'main' && remotes.includes('origin')) {
      const pullRes = gitRunner(['pull', '--ff-only', 'origin', 'main', '--tags'], {
        cwd: resolvedRoot,
        env,
        timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
      });
      if (!pullRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(pullRes.stderr || 'git pull --ff-only failed', 140),
        };
      }
      const installScript = path.join(resolvedRoot, 'scripts', 'install-all.js');
      const syncRes = installRunner(installScript, { cwd: resolvedRoot, env, harness });
      if (!syncRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
        };
      }
      return {
        ok: true,
        method: 'git-ff-install',
        installedVersion: readInstalledVersion(resolvedRoot),
      };
    }
  }

  // Strategy 2: Standalone/cached install — shallow-clone release tag into a private temp dir,
  // verify manifest version matches tag, and sync installed harness copy.
  const safeVer = normalizeSemver(latestVersion);
  if (!safeVer || safeVer.includes('-')) {
    return { ok: false, error: 'Invalid target version for standalone update' };
  }
  const tmpDir = fs.mkdtempSync(
    path.join(os.tmpdir(), `edgelord-auto-update-${crypto.randomBytes(4).toString('hex')}-`)
  );
  try {
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpDir, 0o700);
    }
    const cloneDir = path.join(tmpDir, 'repo');
    const cloneRes = gitRunner(
      ['clone', '--depth', '1', '--branch', `v${safeVer}`, '--', repoGitUrl, cloneDir],
      { cwd: tmpDir, env, timeoutMs: DEFAULT_GIT_TIMEOUT_MS }
    );
    if (!cloneRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(cloneRes.stderr || `git clone v${safeVer} failed`, 140),
      };
    }

    const versionCheck = verifyClonedManifestVersion(cloneDir, safeVer);
    if (!versionCheck.ok) {
      return { ok: false, error: versionCheck.error };
    }

    const installScript = path.join(cloneDir, 'scripts', 'install-all.js');
    const syncRes = installRunner(installScript, { cwd: cloneDir, env, harness });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'release-clone-install',
      installedVersion: versionCheck.installedVersion,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Check for updates (every `intervalHours`, default 24h) and apply automatically
 * if a newer release exists, CrewFlashMob is not already managing persona updates,
 * and EdgeLord is running inside a CLI harness.
 */
async function checkAndMaybeAutoUpdate(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const force = Boolean(opts.force);
  const checkOnly = Boolean(opts.checkOnly);
  const fetchLatest = typeof opts.fetchLatest === 'function' ? opts.fetchLatest : fetchLatestReleaseVersion;
  const applyUpdate = typeof opts.applyUpdate === 'function' ? opts.applyUpdate : applyEdgelordUpdate;

  const state = readAutoUpdateState({ env, rootDir });
  const installedVersion = readInstalledVersion(rootDir);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);

  if (state.lastCheckStatus === 'symlink_rejected') {
    return {
      ok: false,
      checked: false,
      updated: false,
      status: 'symlink_rejected',
      error: state.lastError || 'Refusing symlink in auto-update state path',
      installedVersion,
      latestVersion: null,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  if (!force && !state.enabled) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_disabled',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  // Defer to CrewFlashMob when present & managing persona updates (zero race/duplication)
  if (!opts.ignoreFlashmob) {
    const deferral = isCrewFlashMobManagingUpdates(env);
    if (deferral.deferred) {
      return {
        ok: true,
        checked: false,
        updated: false,
        deferred: true,
        status: 'deferred_to_flashmob',
        reason: deferral.reason,
        installedVersion,
        latestVersion: state.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state,
      };
    }
  }

  if (isEnclaveOrNoNetwork(env)) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'skipped_enclave',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_enclave',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  const dueInfo = isUpdateCheckDue(state, nowMs);
  if (!force && !dueInfo.due) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: state.lastCheckStatus || 'not_due',
      reason: dueInfo.reason,
      nextCheckAt: dueInfo.nextCheckAt,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  const releaseLock = tryAcquireUpdateLock(lockPath, cfgDir, nowMs);
  if (!releaseLock) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'locked',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  try {
    const latestRes = await fetchLatest({
      installedVersion,
      env,
      rootDir,
      timeoutMs: opts.timeoutMs,
    });
    if (!latestRes || !latestRes.ok || !normalizeSemver(latestRes.version)) {
      const errMsg = sanitizeShortText(
        (latestRes && latestRes.error) || 'Failed to resolve latest release version',
        160
      );
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'error',
          lastHarness: harnessInfo.harness,
          lastError: errMsg,
        },
        { env, rootDir }
      );
      return {
        ok: false,
        checked: true,
        updated: false,
        status: 'error',
        error: errMsg,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    const latestVersion = normalizeSemver(latestRes.version);
    const cmp = compareSemver(latestVersion, installedVersion);

    if (cmp === null || cmp <= 0) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'up_to_date',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        status: 'up_to_date',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    // Newer version available
    if (checkOnly) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'update_available',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'update_available',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (!harnessInfo.isCliHarness && !opts.allowNonCli) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'skipped_non_cli',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'skipped_non_cli',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: false,
        state: nextState,
      };
    }

    const applyRes = await applyUpdate({
      installedVersion,
      latestVersion,
      rootDir,
      env,
      harness: harnessInfo.harness,
    });

    if (applyRes && applyRes.ok) {
      const updatedVersion = normalizeSemver(applyRes.installedVersion) || latestVersion;
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion: updatedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'updated',
          lastUpdatedAt: nowIso,
          lastUpdatedFrom: installedVersion,
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: true,
        status: 'updated',
        method: applyRes.method || 'auto',
        previousVersion: installedVersion,
        installedVersion: updatedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: true,
        state: nextState,
      };
    }

    const applyErr = sanitizeShortText(
      (applyRes && applyRes.error) || 'Failed to apply EdgeLord update',
      160
    );
    const nextStatus = applyRes && applyRes.skippedDirtyWorktree ? 'update_available' : 'error';
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        latestVersion,
        lastCheckedAt: nowIso,
        lastCheckStatus: nextStatus,
        lastHarness: harnessInfo.harness,
        lastError: applyErr,
      },
      { env, rootDir }
    );
    return {
      ok: nextStatus === 'update_available',
      checked: true,
      updated: false,
      updateAvailable: true,
      status: nextStatus,
      error: applyErr,
      installedVersion,
      latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: true,
      state: nextState,
    };
  } finally {
    releaseLock();
  }
}

/**
 * Fast (< 1 ms) non-blocking trigger called by lightweight hooks (SessionStart).
 * Spawns a detached, unref'd background updater ONLY when:
 *   1. Not in a test context (`NODE_TEST_CONTEXT`)
 *   2. Not in enclave / no-network mode (`CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`)
 *   3. Auto-update is enabled (not disabled via env or state file)
 *   4. Running inside a supported CLI harness (never Crew Desktop `CREW_APP=1`)
 *   5. CrewFlashMob is NOT already managing persona auto-updates
 *   6. At least `intervalHours` (default 24h) have elapsed since `lastCheckedAt`
 *   7. No active (non-stale) update lock exists
 */
function maybeSpawnBackgroundUpdateCheck(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const spawnFn = typeof opts.spawn === 'function' ? opts.spawn : spawn;

  if (
    env.NODE_TEST_CONTEXT &&
    !opts.allowInTest &&
    parseEnvBool(env.CREW_AUTO_UPDATE_ALLOW_IN_TEST) !== true
  ) {
    return { spawned: false, reason: 'test_context' };
  }
  if (isEnclaveOrNoNetwork(env)) {
    return { spawned: false, reason: 'enclave' };
  }
  if (isAutoUpdateKilledByEnv(env)) {
    return { spawned: false, reason: 'disabled' };
  }

  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  if (!harnessInfo.isCliHarness) {
    return { spawned: false, reason: 'non_cli_harness', harness: harnessInfo.harness };
  }

  if (!opts.ignoreFlashmob) {
    const deferral = isCrewFlashMobManagingUpdates(env);
    if (deferral.deferred) {
      return { spawned: false, reason: 'deferred_to_flashmob', harness: harnessInfo.harness };
    }
  }

  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  if (state.lastCheckStatus === 'symlink_rejected') {
    return { spawned: false, reason: 'symlink_rejected' };
  }
  const due = isUpdateCheckDue(state, nowMs);
  if (!due.due) {
    return { spawned: false, reason: due.reason, nextCheckAt: due.nextCheckAt };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  try {
    assertNoAncestorSymlinks(lockPath, 'edgelord auto-update lock', cfgDir);
    const lockSt = assertNotSymlinkIfExists(lockPath, 'edgelord auto-update lock');
    if (lockSt && lockSt.isFile() && nowMs - lockSt.mtimeMs < LOCK_STALE_MS) {
      return { spawned: false, reason: 'locked' };
    }
  } catch {
    return { spawned: false, reason: 'lock_error' };
  }

  const workerPath = opts.workerPath || WORKER_SCRIPT_PATH;
  const child = spawnFn(
    process.execPath,
    [workerPath, 'check', '--background', '--harness', harnessInfo.harness],
    {
      detached: true,
      stdio: 'ignore',
      env,
      shell: false,
      windowsHide: true,
    }
  );
  if (child && typeof child.unref === 'function') {
    child.unref();
  }
  return { spawned: true, reason: due.reason, harness: harnessInfo.harness };
}

function getAutoUpdateStatusSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  const deferral = isCrewFlashMobManagingUpdates(env);
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: state.enabled,
    intervalHours: state.intervalHours,
    installedVersion: state.installedVersion,
    latestVersion: state.latestVersion,
    lastCheckedAt: state.lastCheckedAt,
    nextCheckAt: due.nextCheckAt,
    checkDue: !deferral.deferred && due.due,
    status: deferral.deferred ? 'deferred_to_flashmob' : state.lastCheckStatus,
    deferredToFlashmob: deferral.deferred,
    flashmobInstalled: deferral.flashmobInstalled,
    lastUpdatedAt: state.lastUpdatedAt,
    lastUpdatedFrom: state.lastUpdatedFrom,
    lastError: state.lastError,
    harness: harnessInfo.harness,
    isCliHarness: harnessInfo.isCliHarness,
    enclaveBlocked: isEnclaveOrNoNetwork(env),
  };
}

async function runWorkerCli(argv = [], { env = process.env, rootDir = ROOT } = {}) {
  const args = Array.isArray(argv) ? argv : [];
  const action = args[0] && !args[0].startsWith('-') ? args[0].toLowerCase() : 'status';
  const rest = args[0] && !args[0].startsWith('-') ? args.slice(1) : args;

  let background = false;
  let force = false;
  let checkOnly = false;
  let enable = false;
  let disable = false;
  let toggle = false;
  let intervalHours;
  let harness = null;

  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok === '--background') background = true;
    else if (tok === '--force') force = true;
    else if (tok === '--check-only') checkOnly = true;
    else if (tok === '--enable') enable = true;
    else if (tok === '--disable') disable = true;
    else if (tok === '--toggle') toggle = true;
    else if (tok === '--json') { /* JSON is always emitted unless --background */ }
    else if (tok === '--interval-hours') {
      intervalHours = rest[++i];
    } else if (tok.startsWith('--interval-hours=')) {
      intervalHours = tok.slice('--interval-hours='.length);
    } else if (tok === '--harness') {
      harness = rest[++i];
    } else if (tok.startsWith('--harness=')) {
      harness = tok.slice('--harness='.length);
    } else {
      throw new Error(`Unknown flag "${sanitizeShortText(tok, 48)}"`);
    }
  }

  if (action === 'status') {
    const summary = getAutoUpdateStatusSummary({ env, rootDir, harness });
    return { exitCode: 0, stdout: background ? '' : `${JSON.stringify(summary)}\n`, result: summary };
  }

  if (action === 'config') {
    const modeCount = [enable, disable, toggle].filter(Boolean).length;
    if (modeCount > 1) {
      throw new Error('Specify at most one of --enable, --disable, or --toggle');
    }
    const patch = {};
    if (enable) patch.enabled = true;
    if (disable) patch.enabled = false;
    if (toggle) patch.toggle = true;
    if (intervalHours !== undefined) patch.intervalHours = parseIntervalHours(intervalHours);
    const saved = updateAutoUpdateConfig(patch, { env, rootDir });
    const summary = getAutoUpdateStatusSummary({ env, rootDir, harness });
    return {
      exitCode: 0,
      stdout: background ? '' : `${JSON.stringify({ ...summary, saved })}\n`,
      result: summary,
    };
  }

  if (action === 'check') {
    const res = await checkAndMaybeAutoUpdate({
      env,
      rootDir,
      force,
      checkOnly,
      harness,
    });
    return {
      exitCode: res.ok ? 0 : 1,
      stdout: background ? '' : `${JSON.stringify(res)}\n`,
      result: res,
    };
  }

  throw new Error(`Unknown update action "${sanitizeShortText(action, 32)}": expected status, check, or config`);
}

if (require.main === module) {
  runWorkerCli(process.argv.slice(2), { env: process.env, rootDir: ROOT })
    .then(({ exitCode, stdout }) => {
      if (stdout) process.stdout.write(stdout);
      process.exitCode = exitCode;
    })
    .catch((err) => {
      const isBg = process.argv.includes('--background');
      if (!isBg) {
        process.stderr.write(
          `${JSON.stringify({ status: 'error', error: sanitizeShortText(err && err.message ? err.message : String(err), 160) })}\n`
        );
      }
      process.exitCode = 2;
    });
}

module.exports = {
  PERSONA_ID,
  AUTO_UPDATE_SCHEMA_VERSION,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  MAX_GITHUB_RESPONSE_BYTES,
  DEFAULT_HTTP_TIMEOUT_MS,
  CLI_HARNESS_IDS,
  HARDENED_GIT_FLAGS,
  REPO_SLUG,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  readInstalledVersion,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  parseEnvBool,
  isEnclaveOrNoNetwork,
  isAutoUpdateKilledByEnv,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  isCrewFlashMobManagingUpdates,
  defaultAutoUpdateState,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestVersionViaGitTags,
  fetchLatestReleaseVersion,
  runGitSync,
  runInstallAllScript,
  verifyClonedManifestVersion,
  applyEdgelordUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  runWorkerCli,
};
