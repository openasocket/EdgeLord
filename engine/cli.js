#!/usr/bin/env node
'use strict';
// Bounded on-demand CLI entry point for EdgeLord's local Chaos & Hostile Reproducer Engine.
// Pure Node >= 18 stdlib; zero external npm dependencies.
// Dispatches: fuzz, race, crash-sim, openapi, toxiproxy, load, datasets, sarif-intake, audit-diff, update.
// Invariants:
//   - Strict flag & subcommand validation (unknown flags/subcommands exit 2 with concise JSON error)
//   - Default stdout JSON capped at <= 8192 UTF-8 bytes (including trailing LF)
//   - All output sanitized through hooks/campaign.js sanitizeText / findSensitiveViolation
//   - Raw verbose logs written atomically under .local/edgelord/ (or validated --out) ONLY when invoked
//   - Loopback-only enforcement for openapi, toxiproxy, and load via engine/loopback-faults.js
//   - Zero outbound network I/O for datasets, sarif-intake, and audit-diff (--enclave safe)

const fs = require('fs');
const path = require('path');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  assertNotProtectedOutputPath,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { CATEGORIES } = require('../hooks/corpus');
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
  DEFAULT_SEED,
  MAX_DATASET_SAMPLE_LIMIT,
  runRaceStorm,
  runCrashRecoveryChaos,
  runPayloadFuzz,
  compactSummary,
} = require('./chaos-runner');
const {
  ALLOWED_LOAD_TOOLS,
  TOXIPROXY_PROFILES,
  runSchemathesisFuzz,
  runToxiproxyFault,
  runLocalLoadSpike,
} = require('./loopback-faults');
const {
  MAX_QUERY_LIMIT,
  ADVERSARIAL_SLICES,
  DatasetError,
  validateDatasetId,
  getDatasetStatus,
  queryDataset,
} = require('./datasets');
const {
  SarifBridgeError,
  ingestSarifToInbox,
} = require('./sarif-bridge');
const {
  StaticGateAuditError,
  auditDiff,
} = require('./static-gate-audit');
const {
  ToonFormatError,
  capToonPayload,
  resolveOutputFormat,
} = require('./toon-format');
const {
  parseIntervalHours,
  checkAndMaybeAutoUpdate,
  updateAutoUpdateConfig,
  getAutoUpdateStatusSummary,
} = require('../lib/auto-update');

const MAX_UINT32 = 0xffffffff;
const MAX_JSON_PAYLOAD_BYTES = MAX_SUMMARY_BYTES - 1; // Reserve 1 byte for trailing LF
const MAX_ATTR_ENTRIES = 16;
const MAX_ATTRIBUTES_JSON_BYTES = 4096;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_TARGET_EXTS = new Set(['.js', '.cjs']);
const ALLOWED_CATEGORIES = new Set(['all', ...Object.keys(CATEGORIES)]);
const ALLOWED_ADVERSARIAL_SLICES = new Set(['all', ...ADVERSARIAL_SLICES]);
const ALLOWED_DATASET_ACTIONS = new Set(['status', 'query']);
const CISA_KEV_EPSS_SLICES = new Set(['kev', 'epss', 'cve', 'cwe']);
const DATASET_VALIDATION_CODES = new Set([
  'INVALID_DATASET_ID',
  'UNKNOWN_DATASET',
  'INVALID_VERSION',
  'INVALID_DATASET_VERSION',
  'INVALID_MANIFEST',
  'INVALID_SHA256',
  'BUNDLE_TOO_LARGE',
  'INVALID_SLICE',
  'INVALID_CVE',
  'INVALID_CWE',
  'INVALID_QUERY',
  'INVALID_LIMIT',
  'INVALID_OUTPUT_FORMAT',
  'INVALID_PATH',
  'INVALID_CONFIG_DIR',
  'SYMLINK_REJECTED',
  'PATH_TRAVERSAL',
]);
const SARIF_VALIDATION_CODES = new Set([
  'INVALID_PATH',
  'INVALID_OUTPUT_FORMAT',
  'SYMLINK_REJECTED',
  'PATH_TRAVERSAL',
  'NOT_REGULAR_FILE',
  'FILE_NOT_FOUND',
  'SARIF_TOO_LARGE',
  'SIZE_EXCEEDED',
  'INVALID_JSON',
  'INVALID_SARIF',
  'UNSUPPORTED_SARIF_VERSION',
  'INVALID_FINDING',
  'INVALID_OUT_DIR',
]);
const CLI_WIRE_TAG_RE =
  /\[(?:CREW|EDGELORD|RAINMAKER|NECKBEARD|PROPELLERHEAD|HIPSTER|REDLINE|INFRASMITH|TINFOIL|HEADHONCHO|PACEMAKER|DEALMAKER|CLOUTCHASER|STORYTELLER|MEASUREUP|USERCHAMP)-[A-Z0-9_-]{1,64}(?:[^A-Z0-9_\]-][^\]]{0,512})?\]|<\/?untrusted_[a-z0-9_-]{1,64}(?:[^a-z0-9_>-][^>]{0,512})?>/gi;
const ALLOWED_STREAMS = new Set(['downstream', 'upstream']);
const ALLOWED_HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const SAFE_CHECKS_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*(?:,[A-Za-z0-9][A-Za-z0-9_-]*)*$/;
const SAFE_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_CARGO_TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

class CliUsageError extends Error {
  constructor(message, details = null) {
    super(message);
    this.name = 'CliUsageError';
    this.exitCode = 2;
    this.code = 'USAGE_ERROR';
    this.details = details;
  }
}

class CliValidationError extends Error {
  constructor(message, details = null, code = 'VALIDATION_ERROR', exitCode = 2) {
    super(message);
    this.name = 'CliValidationError';
    this.exitCode = exitCode;
    this.code = code;
    this.details = details;
  }
}

function rethrowDomainError(err) {
  if (err instanceof CliUsageError || err instanceof CliValidationError) {
    throw err;
  }
  if (err instanceof StaticGateAuditError) {
    throw err;
  }
  if (err instanceof DatasetError) {
    const exitCode = DATASET_VALIDATION_CODES.has(err.code) ? 2 : 1;
    throw new CliValidationError(err.message, null, err.code || 'DATASET_ERROR', exitCode);
  }
  if (err instanceof SarifBridgeError) {
    const exitCode = SARIF_VALIDATION_CODES.has(err.code) ? 2 : 1;
    throw new CliValidationError(err.message, null, err.code || 'SARIF_ERROR', exitCode);
  }
  throw err;
}

function hasAnySensitiveStringLeak(str) {
  const s = String(str || '');
  return Boolean(findSensitiveViolation(s) || findSecret(s, 'full') || findSourceDlpViolation(s) || hasPathDlpViolation(s));
}

function formatSafeCliOutPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath).split(path.sep).join('/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && !hasAnySensitiveStringLeak(rel)) {
    return rel;
  }
  const base = path.basename(absPath).replace(/[^A-Za-z0-9._-]/g, '_') || 'output.json';
  return hasAnySensitiveStringLeak(base) ? 'redacted.json' : base;
}

function readPackageVersion() {
  try {
    const pkgPath = path.join(__dirname, '..', 'package.json');
    const raw = readRegularFileBounded(pkgPath, 256 * 1024, 'package.json');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.version === 'string' && /^[0-9]+\.[0-9]+\.[0-9]+/.test(parsed.version)) {
      return parsed.version;
    }
  } catch {
    /* ignore */
  }
  return '0.0.0';
}

function sanitizeBrief(raw, maxLen = 200) {
  let cleaned = stripInvisibleChars(String(raw == null ? '' : raw))
    .replace(/[\u2028\u2029]/g, ' ')
    .replace(CLI_WIRE_TAG_RE, '[wire-tag-redacted]');
  cleaned = sanitizeText(cleaned, maxLen);
  cleaned = stripInvisibleChars(cleaned)
    .replace(/[\u2028\u2029]/g, ' ')
    .replace(CLI_WIRE_TAG_RE, '[wire-tag-redacted]');
  if (hasAnySensitiveStringLeak(cleaned)) {
    cleaned = cleaned.replace(/[A-Za-z0-9+/_-]{12,}={0,2}/g, (tok) =>
      hasAnySensitiveStringLeak(tok) ? '[redacted]' : tok
    );
    cleaned = sanitizeText(cleaned, maxLen).replace(CLI_WIRE_TAG_RE, '[wire-tag-redacted]');
    if (hasAnySensitiveStringLeak(cleaned)) {
      return '[redacted]';
    }
  }
  return cleaned;
}

const MAX_CLI_WALK_NODES = 4096;

function sanitizeJsonValue(value, depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 8 || state.nodes >= MAX_CLI_WALK_NODES) return '[truncated]';
  state.nodes += 1;
  if (value === null || value === undefined) return value;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string') {
    return sanitizeBrief(value, 240);
  }
  if (typeof value === 'object') {
    if (seen.has(value)) return '[circular]';
    seen.add(value);
    if (Array.isArray(value)) {
      return value.slice(0, 32).map((item) => sanitizeJsonValue(item, depth + 1, seen, state));
    }
    const out = {};
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      if (state.nodes >= MAX_CLI_WALK_NODES) break;
      const v = value[key];
      if (v === undefined) continue;
      out[key] = sanitizeJsonValue(v, depth + 1, seen, state);
    }
    return out;
  }
  return sanitizeBrief(String(value), 120);
}

const LOOPBACK_URL_MASK_RE = /https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?(?=$|\/|\?|#|\s|["',)}\]])/gi;
const LOOPBACK_ADDR_MASK_RE = /(?:\b127\.0\.0\.1(?::\d{1,5})?\b|\[::1\](?::\d{1,5})?)/g;

function truncateUtf8Str(str, maxBytes) {
  const s = String(str == null ? '' : str);
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  if (maxBytes <= 0) return '';
  let lo = 0;
  let hi = s.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (Buffer.byteLength(s.slice(0, mid), 'utf8') <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  let cut = lo;
  if (cut > 0) {
    const code = s.charCodeAt(cut - 1);
    if (code >= 0xd800 && code <= 0xdbff) cut -= 1;
  }
  return s.slice(0, cut);
}

function maskSafeLoopbackInPlan(value, depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 8 || value === null || value === undefined || state.nodes >= MAX_CLI_WALK_NODES) return value;
  state.nodes += 1;
  if (typeof value === 'string') {
    return value
      .replace(LOOPBACK_URL_MASK_RE, '<loopback-url> ')
      .replace(LOOPBACK_ADDR_MASK_RE, '<loopback-addr>');
  }
  if (typeof value === 'object') {
    if (seen.has(value)) return '[circular]';
    seen.add(value);
    if (Array.isArray(value)) {
      return value.map((item) => maskSafeLoopbackInPlan(item, depth + 1, seen, state));
    }
    const out = {};
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      if (state.nodes >= MAX_CLI_WALK_NODES) break;
      out[key] = maskSafeLoopbackInPlan(value[key], depth + 1, seen, state);
    }
    return out;
  }
  return value;
}

function hasSensitiveLeafInObject(value, depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 8 || value === null || value === undefined || state.nodes >= MAX_CLI_WALK_NODES) return false;
  state.nodes += 1;
  if (typeof value === 'string') {
    return Boolean(findSecret(value, 'full') || findSourceDlpViolation(value));
  }
  if (typeof value === 'object') {
    if (seen.has(value)) return false;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) {
        if (state.nodes >= MAX_CLI_WALK_NODES) break;
        if (hasSensitiveLeafInObject(item, depth + 1, seen, state)) return true;
      }
      return false;
    }
    for (const k of Object.keys(value)) {
      if (state.nodes >= MAX_CLI_WALK_NODES) break;
      if (hasSensitiveLeafInObject(value[k], depth + 1, seen, state)) return true;
    }
  }
  return false;
}

function hasUnexpectedSensitiveLeak(obj) {
  const inspectObj = Object.prototype.hasOwnProperty.call(obj, 'plan')
    ? { ...obj, plan: maskSafeLoopbackInPlan(obj.plan) }
    : obj;
  const serialized = JSON.stringify(inspectObj);
  if (
    findSensitiveViolation(serialized, inspectObj) ||
    findSecret(serialized, 'full') ||
    findSourceDlpViolation(serialized) ||
    hasSensitiveLeafInObject(inspectObj)
  ) {
    return true;
  }
  for (const pathKey of ['rawLogPath', 'outPath', 'sourceFile', 'base', 'query', 'id', 'error']) {
    if (typeof inspectObj[pathKey] === 'string' && hasPathDlpViolation(inspectObj[pathKey])) {
      return true;
    }
  }
  return false;
}

/**
 * Serializes a JSON payload with trailing LF guaranteed <= maxBytes UTF-8 bytes
 * and free of sensitive pattern leaks.
 */
function serializeBoundedJson(payload, maxBytes = MAX_SUMMARY_BYTES) {
  const limit = Math.max(256, Math.min(MAX_SUMMARY_BYTES, Math.floor(Number(maxBytes) || MAX_SUMMARY_BYTES)));
  let obj = payload && typeof payload === 'object' && !Array.isArray(payload)
    ? { ...payload }
    : { value: sanitizeBrief(String(payload), 200) };

  const encode = (candidate) => `${JSON.stringify(candidate)}\n`;

  const buildMinimal = (source, redactError = false) => {
    const statusRaw = typeof source.status === 'string' ? sanitizeBrief(source.status, 32) : 'error';
    const minimal = {
      status: truncateUtf8Str(statusRaw, 32) || 'error',
      ...(typeof source.id === 'string' ? { id: truncateUtf8Str(sanitizeBrief(source.id, 32), 32) } : {}),
      ...(typeof source.faults === 'number' && Number.isFinite(source.faults) ? { faults: source.faults } : {}),
      ...(typeof source.vectorsFired === 'number' && Number.isFinite(source.vectorsFired) ? { vectorsFired: source.vectorsFired } : {}),
      truncated: true,
    };
    if (typeof source.error === 'string') {
      const budgetForError = Math.max(16, Math.min(120, limit - Buffer.byteLength(encode(minimal), 'utf8') - 24));
      minimal.error = redactError ? '[redacted]' : truncateUtf8Str(sanitizeBrief(source.error, budgetForError), budgetForError);
    }
    if (Buffer.byteLength(encode(minimal), 'utf8') > limit) {
      delete minimal.error;
    }
    if (Buffer.byteLength(encode(minimal), 'utf8') > limit) {
      delete minimal.id;
    }
    return minimal;
  };

  // Run OPSEC sanitization BEFORE byte-cap trimming so redactions cannot expand past limit.
  if (hasUnexpectedSensitiveLeak(obj)) {
    obj = sanitizeJsonValue(obj);
  }

  let line = encode(obj);

  if (Buffer.byteLength(line, 'utf8') > limit) {
    obj.truncated = true;
    // Drop optional bulky fields first if present.
    for (const dropKey of ['plan', 'metrics', 'cleanup', 'details', 'allowedFlags', 'subcommands', 'toolVersion', 'cargoFuzz', 'dataset']) {
      if (Buffer.byteLength(encode(obj), 'utf8') <= limit) break;
      if (Object.prototype.hasOwnProperty.call(obj, dropKey)) {
        delete obj[dropKey];
      }
    }
    for (const arrKey of ['minimalReproducers', 'findings', 'reproducers', 'records']) {
      if (!Array.isArray(obj[arrKey]) || obj[arrKey].length === 0) continue;
      if (Buffer.byteLength(encode(obj), 'utf8') <= limit) break;
      const origArr = obj[arrKey];
      let lo = 0;
      let hi = origArr.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        obj[arrKey] = origArr.slice(0, mid);
        if (Buffer.byteLength(encode(obj), 'utf8') <= limit) lo = mid;
        else hi = mid - 1;
      }
      obj[arrKey] = origArr.slice(0, lo);
      if (Buffer.byteLength(encode(obj), 'utf8') > limit) {
        obj[arrKey] = [];
      }
    }
    for (const trimKey of ['error', 'reason', 'installHint', 'usage', 'rawLogPath']) {
      if (Buffer.byteLength(encode(obj), 'utf8') <= limit) break;
      if (typeof obj[trimKey] === 'string' && Buffer.byteLength(obj[trimKey], 'utf8') > 96) {
        obj[trimKey] = truncateUtf8Str(sanitizeBrief(obj[trimKey], 96), 96);
      }
    }
    line = encode(obj);
    if (Buffer.byteLength(line, 'utf8') > limit) {
      obj = buildMinimal(obj, false);
      line = encode(obj);
    }
  }

  // Final defense-in-depth OPSEC & UTF-8 byte-budget verification.
  if (hasUnexpectedSensitiveLeak(obj)) {
    obj = buildMinimal(obj, true);
    line = encode(obj);
  }
  if (Buffer.byteLength(line, 'utf8') > limit) {
    line = encode({ status: 'error', truncated: true });
  }

  return line;
}

/**
 * Serializes a TOON payload with trailing LF guaranteed <= maxBytes UTF-8 bytes
 * (capping AFTER TOON encoding via capToonPayload) and free of sensitive pattern leaks.
 */
function serializeBoundedToon(payload, maxBytes = MAX_SUMMARY_BYTES) {
  const limit = Math.max(256, Math.min(MAX_SUMMARY_BYTES, Math.floor(Number(maxBytes) || MAX_SUMMARY_BYTES)));
  let obj = payload && typeof payload === 'object' && !Array.isArray(payload)
    ? { ...payload }
    : { value: sanitizeBrief(String(payload), 200) };

  // Strip stale JSON byte-count field if present so TOON stays clean.
  delete obj.outputBytes;

  // Run OPSEC sanitization BEFORE TOON byte-cap trimming so redactions cannot expand past limit.
  if (hasUnexpectedSensitiveLeak(obj)) {
    obj = sanitizeJsonValue(obj);
  }

  let out = `${capToonPayload(obj, limit - 1)}\n`;

  const inspectOut = Object.prototype.hasOwnProperty.call(obj, 'plan')
    ? out
        .replace(LOOPBACK_URL_MASK_RE, '<loopback-url> ')
        .replace(LOOPBACK_ADDR_MASK_RE, '<loopback-addr>')
    : out;

  if (
    findSensitiveViolation(inspectOut, obj) ||
    findSecret(inspectOut, 'full') ||
    findSourceDlpViolation(inspectOut)
  ) {
    const statusRaw = typeof obj.status === 'string' ? sanitizeBrief(obj.status, 32) : 'error';
    const minimal = {
      status: truncateUtf8Str(statusRaw, 32) || 'error',
      ...(typeof obj.id === 'string' ? { id: truncateUtf8Str(sanitizeBrief(obj.id, 32), 32) } : {}),
      ...(typeof obj.faults === 'number' && Number.isFinite(obj.faults) ? { faults: obj.faults } : {}),
      ...(typeof obj.vectorsFired === 'number' && Number.isFinite(obj.vectorsFired) ? { vectorsFired: obj.vectorsFired } : {}),
      truncated: true,
    };
    out = `${capToonPayload(minimal, limit - 1)}\n`;
  }

  if (Buffer.byteLength(out, 'utf8') > limit) {
    out = `${capToonPayload({ status: 'error', truncated: true }, limit - 1)}\n`;
  }

  return out;
}

function buildErrorPayload(err, context = {}) {
  const code = (err && typeof err.code === 'string' && err.code) || 'RUNTIME_ERROR';
  const msg = sanitizeBrief((err && err.message) || String(err || 'Unknown error'), 240);
  const payload = {
    status: 'error',
    code,
    error: msg,
  };
  if (context.subcommand) {
    payload.subcommand = sanitizeBrief(context.subcommand, 48);
  }
  if (err && err.details && typeof err.details === 'object') {
    for (const [k, v] of Object.entries(err.details)) {
      if (FORBIDDEN_KEYS.has(k) || v === undefined) continue;
      payload[k] = sanitizeJsonValue(v);
    }
  }
  return payload;
}

function parseStrictUint32(raw, flagName) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new CliUsageError(`Invalid ${flagName}: expected uint32 integer (0..${MAX_UINT32})`);
  }
  const trimmed = raw.trim();
  let num;
  if (/^\d+$/.test(trimmed)) {
    num = Number(trimmed);
  } else if (/^0[xX][0-9a-fA-F]+$/.test(trimmed)) {
    num = Number.parseInt(trimmed, 16);
  } else {
    throw new CliUsageError(`Invalid ${flagName}: expected uint32 integer (0..${MAX_UINT32})`);
  }
  if (!Number.isSafeInteger(num) || num < 0 || num > MAX_UINT32) {
    throw new CliUsageError(`Out-of-range ${flagName}: expected integer in [0, ${MAX_UINT32}]`);
  }
  return num >>> 0;
}

function parseStrictIntRange(raw, flagName, min, max) {
  if (typeof raw !== 'string' || !/^-?\d+$/.test(raw.trim())) {
    throw new CliUsageError(`Invalid ${flagName}: expected integer in [${min}, ${max}]`);
  }
  const num = Number(raw.trim());
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new CliUsageError(`Out-of-range ${flagName}: expected integer in [${min}, ${max}]`);
  }
  return num;
}

function parseStrictFloatRange(raw, flagName, min, max) {
  if (typeof raw !== 'string' || !/^-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(raw.trim())) {
    throw new CliUsageError(`Invalid ${flagName}: expected finite number in [${min}, ${max}]`);
  }
  const num = Number(raw.trim());
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new CliUsageError(`Out-of-range ${flagName}: expected number in [${min}, ${max}]`);
  }
  return num;
}

function parseBoolLiteral(raw, flagName) {
  const lower = String(raw).trim().toLowerCase();
  if (lower === 'true' || lower === '1') return true;
  if (lower === 'false' || lower === '0') return false;
  throw new CliUsageError(`Invalid boolean value for ${flagName}: expected true or false`);
}

function parseOutFlagValue(raw, cwd) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new CliUsageError('Invalid --out: expected non-empty file path');
  }
  if (raw.includes('\0') || /^\\\\[^\\]/.test(raw) || /^\/\/[^/]/.test(raw)) {
    throw new CliValidationError('Refusing NUL byte or UNC prefix in --out path');
  }
  const resolved = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(cwd, raw);
  try {
    assertNotProtectedOutputPath(resolved, '--out path');
    assertNoAncestorSymlinks(resolved, '--out path');
    const st = assertNotSymlinkIfExists(resolved, '--out path');
    if (st && st.isDirectory()) {
      throw new CliValidationError('--out path points to a directory; expected a file path');
    }
  } catch (err) {
    if (err instanceof CliValidationError || err instanceof CliUsageError) throw err;
    const msg = err && err.message ? err.message : String(err);
    const code = /protected destination/i.test(msg) ? 'PATH_TRAVERSAL' : 'VALIDATION_ERROR';
    throw new CliValidationError(msg, null, code, 2);
  }
  return resolved;
}

function validateTargetModulePath(rawPath, cwd) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new CliUsageError('Invalid --target: expected path to a local JS module');
  }
  if (rawPath.includes('\0')) {
    throw new CliValidationError('Refusing NUL byte in --target path');
  }
  const resolved = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(cwd, rawPath);
  const ext = path.extname(resolved).toLowerCase();
  if (!ALLOWED_TARGET_EXTS.has(ext)) {
    throw new CliValidationError('Refusing --target: only .js and .cjs modules are permitted');
  }
  let st;
  try {
    assertNoAncestorSymlinks(resolved, 'target module');
    st = assertNotSymlinkIfExists(resolved, 'target module');
  } catch (err) {
    throw new CliValidationError(err && err.message ? err.message : String(err));
  }
  if (!st) {
    throw new CliValidationError(`Target module does not exist: ${path.basename(resolved)}`);
  }
  if (!st.isFile()) {
    throw new CliValidationError(`Target module is not a regular file: ${path.basename(resolved)}`);
  }
  return resolved;
}

function loadTargetModule(rawPath, cwd) {
  const resolved = validateTargetModulePath(rawPath, cwd);
  return require(resolved);
}

function parseCategoriesFlag(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new CliUsageError(`Invalid --category: expected "all" or CSV of [${Object.keys(CATEGORIES).join(', ')}]`);
  }
  const parts = raw
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new CliUsageError(`Invalid --category: expected "all" or CSV of [${Object.keys(CATEGORIES).join(', ')}]`);
  }
  for (const part of parts) {
    if (!ALLOWED_CATEGORIES.has(part)) {
      throw new CliUsageError(
        `Unknown --category "${sanitizeBrief(part, 32)}": allowed [${[...ALLOWED_CATEGORIES].join(', ')}]`
      );
    }
  }
  return parts.includes('all') ? 'all' : [...new Set(parts)];
}

function parseToxiproxyAttributes(attrList, attributesJson) {
  const hasAttrs = Array.isArray(attrList) && attrList.length > 0;
  const hasJson = typeof attributesJson === 'string';
  if (!hasAttrs && !hasJson) return undefined;

  const merged = {};
  if (hasJson) {
    if (Buffer.byteLength(attributesJson, 'utf8') > MAX_ATTRIBUTES_JSON_BYTES) {
      throw new CliUsageError(`--attributes JSON exceeds ${MAX_ATTRIBUTES_JSON_BYTES}-byte limit`);
    }
    // Reject forbidden keys even in raw JSON text before parsing.
    if (/"(?:__proto__|constructor|prototype)"\s*:/.test(attributesJson)) {
      throw new CliValidationError('Refusing unsafe key in --attributes JSON');
    }
    let parsed;
    try {
      parsed = JSON.parse(attributesJson);
    } catch {
      throw new CliUsageError('Invalid --attributes: expected valid JSON object');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new CliUsageError('Invalid --attributes: expected plain JSON object');
    }
    for (const key of Object.keys(parsed)) {
      if (FORBIDDEN_KEYS.has(key)) {
        throw new CliValidationError(`Refusing unsafe key "${key}" in --attributes`);
      }
      const val = parsed[key];
      if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
        throw new CliUsageError(`Invalid --attributes.${sanitizeBrief(key, 32)}: expected non-negative integer`);
      }
      Object.defineProperty(merged, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  if (hasAttrs) {
    if (attrList.length > MAX_ATTR_ENTRIES) {
      throw new CliUsageError(`Too many --attr flags (max ${MAX_ATTR_ENTRIES})`);
    }
    for (const pair of attrList) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx <= 0 || eqIdx === pair.length - 1) {
        throw new CliUsageError('Invalid --attr: expected key=integer');
      }
      const key = pair.slice(0, eqIdx).trim();
      const rawVal = pair.slice(eqIdx + 1).trim();
      if (!key || FORBIDDEN_KEYS.has(key) || !/^[A-Za-z0-9_]{1,48}$/.test(key)) {
        throw new CliValidationError(`Refusing invalid --attr key "${sanitizeBrief(key, 32)}"`);
      }
      if (!/^\d+$/.test(rawVal)) {
        throw new CliUsageError(`Invalid --attr value for "${key}": expected non-negative integer`);
      }
      const num = Number(rawVal);
      if (!Number.isSafeInteger(num)) {
        throw new CliUsageError(`Out-of-range --attr value for "${key}"`);
      }
      Object.defineProperty(merged, key, {
        value: num,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  return merged;
}

function resolveDefaultDryRunSchema(cwd) {
  const candidates = [
    path.join(cwd, 'openapi.yaml'),
    path.join(cwd, 'openapi.yml'),
    path.join(cwd, 'openapi.json'),
    path.join(cwd, 'SPEC.md'),
    path.join(__dirname, '..', 'SPEC.md'),
  ];
  for (const candidate of candidates) {
    try {
      const st = fs.lstatSync(candidate);
      if (!st.isSymbolicLink() && st.isFile()) {
        return candidate;
      }
    } catch {
      /* continue */
    }
  }
  return null;
}

// Subcommand flag registries: each flag specifies { type: 'boolean'|'string'|'repeatable', key }
function buildFlagMap(entries) {
  const map = new Map();
  for (const [flag, spec] of entries) {
    map.set(flag, Object.freeze(spec));
  }
  return map;
}

const COMMON_FLAGS = [
  ['--out', { type: 'string', key: 'out' }],
  ['--json', { type: 'boolean', key: 'json' }],
  ['--format', { type: 'string', key: 'format' }],
  ['--toon', { type: 'boolean', key: 'toon' }],
  ['--help', { type: 'boolean', key: 'help' }],
  ['-h', { type: 'boolean', key: 'help' }],
];

const SUBCOMMAND_SPECS = new Map([
  ['fuzz', {
    summary: 'Run seeded hostile payload fuzzing with delta-debugging fault shrinking',
    usage: 'edgelord-chaos fuzz [--target <module.js>] [--category <all|csv>] [--dataset-slice <slice>] [--dataset-limit <1..256>] [--seed <uint32>] [--shrink|--no-shrink] [--shrink-steps <1..4096>] [--cargo-fuzz-target <name>] [--cargo-fuzz-runs <int>] [--dry-run] [--out <path>] [--json]',
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--target', { type: 'string', key: 'target' }],
      ['--category', { type: 'string', key: 'category' }],
      ['--dataset-slice', { type: 'string', key: 'datasetSlice' }],
      ['--dataset-limit', { type: 'string', key: 'datasetLimit' }],
      ['--seed', { type: 'string', key: 'seed' }],
      ['--shrink', { type: 'boolean', key: 'shrink' }],
      ['--no-shrink', { type: 'boolean', key: 'noShrink' }],
      ['--shrink-steps', { type: 'string', key: 'shrinkSteps' }],
      ['--cargo-fuzz-target', { type: 'string', key: 'cargoFuzzTarget' }],
      ['--cargo-fuzz-runs', { type: 'string', key: 'cargoFuzzRuns' }],
      ['--dry-run', { type: 'boolean', key: 'dryRun' }],
    ]),
  }],
  ['race', {
    summary: 'Run concurrent TOCTOU race storm & retry-storm amplification harness',
    usage: 'edgelord-chaos race [--target <module.js>] [--concurrency <1..500>] [--retries <1..20>] [--seed <uint32>] [--jitter-ms <0..50>] [--allow-rejections] [--out <path>] [--json]',
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--target', { type: 'string', key: 'target' }],
      ['--concurrency', { type: 'string', key: 'concurrency' }],
      ['--retries', { type: 'string', key: 'retries' }],
      ['--seed', { type: 'string', key: 'seed' }],
      ['--jitter-ms', { type: 'string', key: 'jitterMs' }],
      ['--allow-rejections', { type: 'boolean', key: 'allowRejections' }],
    ]),
  }],
  ['crash-sim', {
    summary: 'Simulate mid-write truncations, corruption, stale .tmp/.lock files, and 3x replay idempotency',
    usage: 'edgelord-chaos crash-sim [--target <module.js>] [--seed <uint32>] [--out <path>] [--json]',
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--target', { type: 'string', key: 'target' }],
      ['--seed', { type: 'string', key: 'seed' }],
    ]),
  }],
  ['openapi', {
    summary: 'Run loopback-only OpenAPI property fuzzing via schemathesis',
    usage: 'edgelord-chaos openapi --schema <path> --base-url <loopback-url> [--max-examples <1..10000>] [--checks <csv>] [--timeout-ms <ms>] [--seed <uint32>] [--dry-run] [--out <path>] [--json]',
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--schema', { type: 'string', key: 'schema' }],
      ['--base-url', { type: 'string', key: 'baseUrl' }],
      ['--url', { type: 'string', key: 'url' }],
      ['--max-examples', { type: 'string', key: 'maxExamples' }],
      ['--checks', { type: 'string', key: 'checks' }],
      ['--timeout-ms', { type: 'string', key: 'timeoutMs' }],
      ['--seed', { type: 'string', key: 'seed' }],
      ['--dry-run', { type: 'boolean', key: 'dryRun' }],
    ]),
  }],
  ['toxiproxy', {
    summary: 'Inject deterministic loopback Toxiproxy fault profiles with guaranteed cleanup',
    usage: 'edgelord-chaos toxiproxy [--toxic <profile>] [--listen <loopback:port>] [--upstream <loopback:port>] [--admin-url <loopback-url>] [--proxy-name <id>] [--toxic-name <id>] [--stream <downstream|upstream>] [--toxicity <0..1>] [--attr <k=v>] [--attributes <json>] [--timeout-ms <ms>] [--seed <uint32>] [--dry-run] [--out <path>] [--json]',
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--toxic', { type: 'string', key: 'toxic' }],
      ['--listen', { type: 'string', key: 'listen' }],
      ['--upstream', { type: 'string', key: 'upstream' }],
      ['--admin-url', { type: 'string', key: 'adminUrl' }],
      ['--proxy-name', { type: 'string', key: 'proxyName' }],
      ['--toxic-name', { type: 'string', key: 'toxicName' }],
      ['--stream', { type: 'string', key: 'stream' }],
      ['--toxicity', { type: 'string', key: 'toxicity' }],
      ['--attr', { type: 'repeatable', key: 'attr' }],
      ['--attributes', { type: 'string', key: 'attributes' }],
      ['--timeout-ms', { type: 'string', key: 'timeoutMs' }],
      ['--seed', { type: 'string', key: 'seed' }],
      ['--dry-run', { type: 'boolean', key: 'dryRun' }],
    ]),
  }],
  ['load', {
    summary: 'Run loopback-only k6 or vegeta local load spikes',
    usage: 'edgelord-chaos load [--tool <k6|vegeta>] --url <loopback-url> [--rps <1..10000>] [--duration <1..300>] [--method <verb>] [--timeout-ms <ms>] [--seed <uint32>] [--dry-run] [--out <path>] [--json]',
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--tool', { type: 'string', key: 'tool' }],
      ['--url', { type: 'string', key: 'url' }],
      ['--target-url', { type: 'string', key: 'targetUrl' }],
      ['--rps', { type: 'string', key: 'rps' }],
      ['--duration', { type: 'string', key: 'duration' }],
      ['--duration-sec', { type: 'string', key: 'durationSec' }],
      ['--method', { type: 'string', key: 'method' }],
      ['--timeout-ms', { type: 'string', key: 'timeoutMs' }],
      ['--seed', { type: 'string', key: 'seed' }],
      ['--dry-run', { type: 'boolean', key: 'dryRun' }],
    ]),
  }],
  ['datasets', {
    summary: 'Inspect status or query SHA-256-verified offline Crew datasets (zero network I/O)',
    usage: 'edgelord-chaos datasets <status|query> [--dataset <id>] [--slice <name>] [--cve <id>] [--cwe <id>] [--query <text>] [--limit <1..100>] [--offset <n>] [--out <path>] [--json]',
    maxPositionals: 1,
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--dataset', { type: 'string', key: 'dataset' }],
      ['--slice', { type: 'string', key: 'slice' }],
      ['--cve', { type: 'string', key: 'cve' }],
      ['--cwe', { type: 'string', key: 'cwe' }],
      ['--query', { type: 'string', key: 'query' }],
      ['--limit', { type: 'string', key: 'limit' }],
      ['--offset', { type: 'string', key: 'offset' }],
    ]),
  }],
  ['sarif-intake', {
    summary: 'Ingest TinFoil SARIF v2.1.0 reports, prioritize via KEV/EPSS/CWE, generate reproducers & inbox faults',
    usage: 'edgelord-chaos sarif-intake <sarif-path> [--confirmed-only] [--emit-reproducers] [--write-inbox] [--out <path>] [--json]',
    maxPositionals: 1,
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--confirmed-only', { type: 'boolean', key: 'confirmedOnly' }],
      ['--emit-reproducers', { type: 'boolean', key: 'emitReproducers' }],
      ['--write-inbox', { type: 'boolean', key: 'writeInbox' }],
    ]),
  }],
  ['audit-diff', {
    summary: 'Run deterministic static Gate 2 / Source DLP / secret / unsafe-code / DOM-XSS diff auditor',
    usage: 'edgelord-chaos audit-diff [--files <csv>] [--base <git-ref>] [--out <path>] [--json]',
    maxPositionals: 0,
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--files', { type: 'repeatable', key: 'files' }],
      ['--base', { type: 'string', key: 'base' }],
    ]),
  }],
  ['update', {
    summary: 'Inspect, configure, or run EdgeLord solo daily (24h) auto-update (defers to CrewFlashMob when present)',
    usage: 'edgelord-chaos update [status|check|config] [--background] [--force] [--check-only] [--enable|--disable|--toggle] [--interval-hours <1..168>] [--harness <id>] [--json]',
    maxPositionals: 1,
    flags: buildFlagMap([
      ...COMMON_FLAGS,
      ['--background', { type: 'boolean', key: 'background' }],
      ['--force', { type: 'boolean', key: 'force' }],
      ['--check-only', { type: 'boolean', key: 'checkOnly' }],
      ['--enable', { type: 'boolean', key: 'enable' }],
      ['--disable', { type: 'boolean', key: 'disable' }],
      ['--toggle', { type: 'boolean', key: 'toggle' }],
      ['--interval-hours', { type: 'string', key: 'intervalHours' }],
      ['--harness', { type: 'string', key: 'harness' }],
    ]),
  }],
]);

const SUBCOMMAND_NAMES = Object.freeze([...SUBCOMMAND_SPECS.keys()]);

/**
 * Strictly parses argv for a single subcommand, rejecting unknown flags,
 * missing values, unexpected positional arguments, and NUL bytes.
 */
function parseSubcommandArgs(subcommand, args) {
  const spec = SUBCOMMAND_SPECS.get(subcommand);
  if (!spec) {
    throw new CliUsageError(`Unknown subcommand: ${sanitizeBrief(subcommand, 48)}`, {
      subcommands: SUBCOMMAND_NAMES,
    });
  }

  const parsed = Object.create(null);
  const allowedFlags = [...spec.flags.keys()];
  const maxPositionals = Number.isInteger(spec.maxPositionals) ? spec.maxPositionals : 0;
  const positionals = [];

  for (let i = 0; i < args.length; i++) {
    const rawToken = args[i];
    if (typeof rawToken !== 'string' || rawToken.includes('\0')) {
      throw new CliValidationError('Refusing NUL byte or non-string CLI argument');
    }
    if (rawToken === '--') {
      throw new CliUsageError(`Unexpected "--" separator for subcommand "${subcommand}"`, {
        subcommand,
        allowedFlags,
      });
    }
    if (!rawToken.startsWith('-')) {
      if (positionals.length < maxPositionals) {
        positionals.push(rawToken);
        continue;
      }
      throw new CliUsageError(
        `Unexpected positional argument "${sanitizeBrief(rawToken, 48)}" for subcommand "${subcommand}"`,
        { subcommand, allowedFlags }
      );
    }

    let flagName = rawToken;
    let inlineValue = null;
    let hasInline = false;
    if (rawToken.startsWith('--')) {
      const eqIdx = rawToken.indexOf('=');
      if (eqIdx !== -1) {
        flagName = rawToken.slice(0, eqIdx);
        inlineValue = rawToken.slice(eqIdx + 1);
        hasInline = true;
      }
    }

    const flagSpec = spec.flags.get(flagName);
    if (!flagSpec) {
      throw new CliUsageError(`Unknown flag "${sanitizeBrief(flagName, 48)}" for subcommand "${subcommand}"`, {
        subcommand,
        allowedFlags,
      });
    }

    if (flagSpec.type === 'boolean') {
      parsed[flagSpec.key] = hasInline ? parseBoolLiteral(inlineValue, flagName) : true;
      continue;
    }

    let value;
    if (hasInline) {
      value = inlineValue;
    } else {
      const next = args[i + 1];
      if (next === undefined || typeof next !== 'string') {
        throw new CliUsageError(`Missing value for flag ${flagName}`, { subcommand });
      }
      if (next.includes('\0')) {
        throw new CliValidationError(`Refusing NUL byte in value for ${flagName}`);
      }
      // Prevent flag-as-value confusion (e.g., `--seed --json`)
      if (next === '-' || next.startsWith('--') || next === '-h' || next === '-v') {
        throw new CliUsageError(`Missing value for flag ${flagName}`, { subcommand });
      }
      value = next;
      i += 1;
    }

    if (flagSpec.type === 'repeatable') {
      if (!Array.isArray(parsed[flagSpec.key])) {
        parsed[flagSpec.key] = [];
      }
      parsed[flagSpec.key].push(value);
    } else {
      parsed[flagSpec.key] = value;
    }
  }

  if (positionals.length > 0) {
    parsed._positionals = positionals;
  }

  return parsed;
}

function formatRootHelpText() {
  const version = readPackageVersion();
  const lines = [
    `edgelord-chaos v${version} — EdgeLord Deterministic Chaos & Hostile Reproducer CLI`,
    '',
    'Usage:',
    '  node engine/cli.js <subcommand> [options]',
    '  edgelord-chaos <subcommand> [options]',
    '',
    'Subcommands:',
    '  fuzz          Hostile payload fuzzing (5-rung corpus + dataset slices + ddmin shrinking)',
    '  race          Concurrent TOCTOU race storm & retry-storm runner',
    '  crash-sim     Mid-write truncation, stale .tmp/.lock & 3x replay idempotency chaos',
    '  openapi       Loopback-only OpenAPI property fuzzing (schemathesis)',
    '  toxiproxy     Loopback-only network fault injection profiles (toxiproxy-cli)',
    '  load          Loopback-only load spikes (k6 / vegeta)',
    '  datasets      Offline SHA-256-verified dataset status & bounded queries (zero network)',
    '  sarif-intake  TinFoil SARIF v2.1.0 triage, reproducer generation & inbox writer',
    '  audit-diff    Deterministic static Gate 2 / DLP / secret / DOM-XSS diff auditor',
    '  update        Solo 24h auto-update status, config & check (defers to CrewFlashMob)',
    '',
    'Global Options:',
    '  -h, --help            Show usage (pass after a subcommand for subcommand options)',
    '  -v, --version         Show CLI version',
    '  --json                Emit compact JSON summary (default output, <= 8192 UTF-8 bytes)',
    '  --format <json|toon>  Select stdout receipt format (json default; opt-in toon <= 8192 B)',
    '  --toon                Shorthand for --format toon (conflicts with --json)',
    '  --out <path>          Write full raw JSON log to explicit path (default: .local/edgelord/)',
    '',
    'Invariants:',
    '  - Stdout JSON is strictly capped at <= 8192 UTF-8 bytes and OPSEC-sanitized.',
    '  - Raw logs are written atomically (O_NOFOLLOW) under .local/edgelord/ only on execution.',
    '  - Network adapters accept ONLY loopback targets (127.0.0.1, ::1, [::1], localhost).',
    '  - Unknown subcommands or flags exit 2 with a concise JSON error on stderr.',
    '',
  ];
  return lines.join('\n');
}

function formatSubcommandHelpText(subcommand) {
  const spec = SUBCOMMAND_SPECS.get(subcommand);
  const lines = [
    `edgelord-chaos ${subcommand} — ${spec.summary}`,
    '',
    'Usage:',
    `  ${spec.usage}`,
    '',
    'Allowed Flags:',
    `  ${[...spec.flags.keys()].join(', ')}`,
    '',
  ];
  return lines.join('\n');
}

async function handleFuzz(opts, ctx) {
  const seed = opts.seed !== undefined ? parseStrictUint32(opts.seed, '--seed') : DEFAULT_SEED;
  if (opts.shrink === true && opts.noShrink === true) {
    throw new CliUsageError('Conflicting flags: --shrink and --no-shrink cannot both be set');
  }
  const shrink = opts.noShrink === true ? false : (opts.shrink !== undefined ? Boolean(opts.shrink) : true);
  const shrinkMaxSteps = opts.shrinkSteps !== undefined
    ? parseStrictIntRange(opts.shrinkSteps, '--shrink-steps', 1, 4096)
    : undefined;
  const categories = opts.category !== undefined ? parseCategoriesFlag(opts.category) : undefined;
  let datasetSlice;
  if (opts.datasetSlice !== undefined) {
    const normSlice = String(opts.datasetSlice).trim().toLowerCase();
    if (!normSlice || normSlice.includes('\0') || normSlice.includes('..') || /[\\/]/.test(normSlice) || !ALLOWED_ADVERSARIAL_SLICES.has(normSlice)) {
      throw new CliValidationError(
        `Invalid --dataset-slice "${sanitizeBrief(opts.datasetSlice, 32)}": allowed [${[...ALLOWED_ADVERSARIAL_SLICES].join(', ')}]`,
        null,
        'INVALID_SLICE'
      );
    }
    datasetSlice = normSlice;
  }
  const datasetLimit = opts.datasetLimit !== undefined
    ? parseStrictIntRange(opts.datasetLimit, '--dataset-limit', 1, MAX_DATASET_SAMPLE_LIMIT)
    : undefined;
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  let cargoFuzzTarget;
  if (opts.cargoFuzzTarget !== undefined) {
    const trimmed = opts.cargoFuzzTarget.trim();
    if (!SAFE_CARGO_TARGET_RE.test(trimmed) || trimmed.includes('..')) {
      throw new CliValidationError('Invalid --cargo-fuzz-target: must start with [A-Za-z0-9] and match [A-Za-z0-9._-]{1,128} without ".."');
    }
    cargoFuzzTarget = trimmed;
  }
  const cargoFuzzRuns = opts.cargoFuzzRuns !== undefined
    ? parseStrictIntRange(opts.cargoFuzzRuns, '--cargo-fuzz-runs', 1, 1000000)
    : undefined;

  let targetOpts = {};
  if (opts.target !== undefined) {
    const mod = loadTargetModule(opts.target, ctx.cwd);
    if (typeof mod === 'function') {
      targetOpts = { targetFn: mod };
    } else if (mod && typeof mod === 'object') {
      const fn = mod.targetFn || mod.validate || mod.check || mod.parse || mod.handle || mod.default;
      if (typeof fn !== 'function') {
        throw new CliValidationError(
          'Target module for fuzz must export a function or { targetFn | validate | check | parse | handle }'
        );
      }
      targetOpts = {
        targetFn: fn,
        ...(typeof mod.isFault === 'function' ? { isFault: mod.isFault } : {}),
        ...(typeof mod.isBreach === 'function' ? { isBreach: mod.isBreach } : {}),
        ...(typeof mod.isBlocked === 'function' ? { isBlocked: mod.isBlocked } : {}),
        ...(typeof mod.createSymlinks === 'boolean' ? { createSymlinks: mod.createSymlinks } : {}),
        ...(Array.isArray(mod.externalVectors) ? { externalVectors: mod.externalVectors } : {}),
      };
    } else {
      throw new CliValidationError('Target module for fuzz must export a function or object');
    }
  }

  let rawReport;
  try {
    rawReport = await runPayloadFuzz({
      ...targetOpts,
      ...(categories !== undefined ? { categories } : {}),
      ...(datasetSlice !== undefined ? { datasetSlice } : {}),
      ...(datasetLimit !== undefined ? { datasetLimit } : {}),
      seed,
      shrink,
      ...(shrinkMaxSteps !== undefined ? { shrinkMaxSteps } : {}),
      ...(cargoFuzzTarget ? { cargoFuzzTarget, cargoFuzzRuns, dryRun: Boolean(opts.dryRun) } : {}),
      cwd: ctx.cwd,
      env: ctx.env,
    });
  } catch (err) {
    rethrowDomainError(err);
  }

  return compactSummary(rawReport, {
    cwd: ctx.cwd,
    outPath,
    maxBytes: MAX_JSON_PAYLOAD_BYTES,
    format: ctx.format,
  });
}

async function handleRace(opts, ctx) {
  const concurrency = opts.concurrency !== undefined
    ? parseStrictIntRange(opts.concurrency, '--concurrency', 1, 500)
    : 12;
  const retries = opts.retries !== undefined
    ? parseStrictIntRange(opts.retries, '--retries', 1, 20)
    : 3;
  const seed = opts.seed !== undefined ? parseStrictUint32(opts.seed, '--seed') : DEFAULT_SEED;
  const toctouJitterMs = opts.jitterMs !== undefined
    ? parseStrictIntRange(opts.jitterMs, '--jitter-ms', 0, 50)
    : 0;
  const allowRejections = Boolean(opts.allowRejections);
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  let targetOpts = {};
  if (opts.target !== undefined) {
    const mod = loadTargetModule(opts.target, ctx.cwd);
    if (typeof mod === 'function') {
      targetOpts = { taskFn: mod };
    } else if (mod && typeof mod === 'object') {
      const fn = mod.taskFn || mod.task || mod.run || mod.default;
      if (typeof fn !== 'function') {
        throw new CliValidationError('Target module for race must export a function or { taskFn, invariantFn? }');
      }
      const invFn = typeof mod.invariantFn === 'function'
        ? mod.invariantFn
        : typeof mod.invariant === 'function'
          ? mod.invariant
          : typeof mod.checkInvariant === 'function'
            ? mod.checkInvariant
            : undefined;
      targetOpts = {
        taskFn: fn,
        ...(invFn ? { invariantFn: invFn } : {}),
      };
    } else {
      throw new CliValidationError('Target module for race must export a function or object');
    }
  }

  const rawReport = await runRaceStorm({
    ...targetOpts,
    concurrency,
    retries,
    seed,
    toctouJitterMs,
    allowRejections,
  });

  return compactSummary(rawReport, {
    cwd: ctx.cwd,
    outPath,
    maxBytes: MAX_JSON_PAYLOAD_BYTES,
    format: ctx.format,
  });
}

async function handleCrashSim(opts, ctx) {
  const seed = opts.seed !== undefined ? parseStrictUint32(opts.seed, '--seed') : DEFAULT_SEED;
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  let targetOpts = {};
  if (opts.target !== undefined) {
    const mod = loadTargetModule(opts.target, ctx.cwd);
    if (typeof mod === 'function') {
      targetOpts = { readerFn: mod };
    } else if (mod && typeof mod === 'object') {
      const fnKeys = ['readerFn', 'reader', 'parseFile', 'lockRecoveryFn', 'lockHandler', 'replayFn', 'applyEventFn', 'writerFn'];
      const hasCallable = fnKeys.some((k) => typeof mod[k] === 'function');
      if (!hasCallable) {
        throw new CliValidationError(
          'Target module for crash-sim must export a reader function or { readerFn?, lockRecoveryFn?, replayFn?, writerFn? }'
        );
      }
      targetOpts = {
        ...(typeof mod.readerFn === 'function' ? { readerFn: mod.readerFn } : {}),
        ...(typeof mod.reader === 'function' ? { reader: mod.reader } : {}),
        ...(typeof mod.parseFile === 'function' ? { parseFile: mod.parseFile } : {}),
        ...(typeof mod.lockRecoveryFn === 'function' ? { lockRecoveryFn: mod.lockRecoveryFn } : {}),
        ...(typeof mod.lockHandler === 'function' ? { lockHandler: mod.lockHandler } : {}),
        ...(typeof mod.replayFn === 'function' ? { replayFn: mod.replayFn } : {}),
        ...(typeof mod.applyEventFn === 'function' ? { applyEventFn: mod.applyEventFn } : {}),
        ...(typeof mod.writerFn === 'function' ? { writerFn: mod.writerFn } : {}),
        ...(typeof mod.stateFn === 'function' ? { stateFn: mod.stateFn } : {}),
        ...(typeof mod.isReaderFailClosed === 'function' ? { isReaderFailClosed: mod.isReaderFailClosed } : {}),
        ...(mod.samplePayload !== undefined ? { samplePayload: mod.samplePayload } : {}),
      };
    } else {
      throw new CliValidationError('Target module for crash-sim must export a function or object');
    }
  }

  const rawReport = await runCrashRecoveryChaos({
    ...targetOpts,
    seed,
  });

  return compactSummary(rawReport, {
    cwd: ctx.cwd,
    outPath,
    maxBytes: MAX_JSON_PAYLOAD_BYTES,
    format: ctx.format,
  });
}

async function handleOpenapi(opts, ctx) {
  if (opts.baseUrl !== undefined && opts.url !== undefined && opts.baseUrl !== opts.url) {
    throw new CliUsageError('Conflicting flags: --base-url and --url cannot disagree');
  }
  const dryRun = Boolean(opts.dryRun);
  let baseUrl = opts.baseUrl !== undefined ? opts.baseUrl : opts.url;
  let schemaPath = opts.schema;

  if (baseUrl === undefined) {
    if (dryRun) {
      baseUrl = 'http://127.0.0.1:8080';
    } else {
      throw new CliUsageError('Missing required flag --base-url for openapi');
    }
  }
  if (schemaPath === undefined) {
    if (dryRun) {
      schemaPath = resolveDefaultDryRunSchema(ctx.cwd);
      if (!schemaPath) {
        throw new CliUsageError('Missing required flag --schema for openapi');
      }
    } else {
      throw new CliUsageError('Missing required flag --schema for openapi');
    }
  }

  const maxExamples = opts.maxExamples !== undefined
    ? parseStrictIntRange(opts.maxExamples, '--max-examples', 1, 10000)
    : undefined;
  const timeoutMs = opts.timeoutMs !== undefined
    ? parseStrictIntRange(opts.timeoutMs, '--timeout-ms', 1000, 600000)
    : undefined;
  const seed = opts.seed !== undefined ? parseStrictUint32(opts.seed, '--seed') : DEFAULT_SEED;
  if (opts.checks !== undefined && (opts.checks.trim().length > 256 || !SAFE_CHECKS_RE.test(opts.checks.trim()))) {
    throw new CliValidationError('Invalid --checks specification');
  }
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  try {
    return await runSchemathesisFuzz({
      schemaPath,
      baseUrl,
      ...(maxExamples !== undefined ? { maxExamples } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(opts.checks !== undefined ? { checks: opts.checks.trim() } : {}),
      seed,
      dryRun,
      outPath,
      cwd: ctx.cwd,
      env: ctx.env,
      maxBytes: MAX_JSON_PAYLOAD_BYTES,
    });
  } catch (err) {
    throw new CliValidationError(err && err.message ? err.message : String(err));
  }
}

async function handleToxiproxy(opts, ctx) {
  const dryRun = Boolean(opts.dryRun);
  const toxicType = opts.toxic !== undefined ? opts.toxic.trim().toLowerCase() : 'latency';
  if (!Object.prototype.hasOwnProperty.call(TOXIPROXY_PROFILES, toxicType)) {
    throw new CliValidationError(
      `Unsupported --toxic "${sanitizeBrief(toxicType, 32)}": allowed [${Object.keys(TOXIPROXY_PROFILES).join(', ')}]`
    );
  }
  if (opts.proxyName !== undefined && !SAFE_IDENTIFIER_RE.test(opts.proxyName)) {
    throw new CliValidationError('Invalid --proxy-name identifier');
  }
  if (opts.toxicName !== undefined && !SAFE_IDENTIFIER_RE.test(opts.toxicName)) {
    throw new CliValidationError('Invalid --toxic-name identifier');
  }
  const stream = opts.stream !== undefined ? opts.stream.trim().toLowerCase() : 'downstream';
  if (!ALLOWED_STREAMS.has(stream)) {
    throw new CliValidationError('Invalid --stream: expected downstream or upstream');
  }
  const toxicity = opts.toxicity !== undefined
    ? parseStrictFloatRange(opts.toxicity, '--toxicity', 0, 1)
    : undefined;
  const timeoutMs = opts.timeoutMs !== undefined
    ? parseStrictIntRange(opts.timeoutMs, '--timeout-ms', 1000, 120000)
    : undefined;
  const seed = opts.seed !== undefined ? parseStrictUint32(opts.seed, '--seed') : DEFAULT_SEED;
  const attributes = parseToxiproxyAttributes(opts.attr, opts.attributes);
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  try {
    return await runToxiproxyFault({
      ...(opts.adminUrl !== undefined ? { adminUrl: opts.adminUrl } : {}),
      ...(opts.listen !== undefined ? { listenAddr: opts.listen } : {}),
      ...(opts.upstream !== undefined ? { upstreamAddr: opts.upstream } : {}),
      ...(opts.proxyName !== undefined ? { proxyName: opts.proxyName } : {}),
      ...(opts.toxicName !== undefined ? { toxicName: opts.toxicName } : {}),
      toxicType,
      stream,
      ...(toxicity !== undefined ? { toxicity } : {}),
      ...(attributes !== undefined ? { attributes } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      seed,
      dryRun,
      outPath,
      cwd: ctx.cwd,
      env: ctx.env,
      maxBytes: MAX_JSON_PAYLOAD_BYTES,
    });
  } catch (err) {
    throw new CliValidationError(err && err.message ? err.message : String(err));
  }
}

async function handleLoad(opts, ctx) {
  if (opts.url !== undefined && opts.targetUrl !== undefined && opts.url !== opts.targetUrl) {
    throw new CliUsageError('Conflicting flags: --url and --target-url cannot disagree');
  }
  if (opts.duration !== undefined && opts.durationSec !== undefined && opts.duration !== opts.durationSec) {
    throw new CliUsageError('Conflicting flags: --duration and --duration-sec cannot disagree');
  }
  const dryRun = Boolean(opts.dryRun);
  const tool = opts.tool !== undefined ? opts.tool.trim().toLowerCase() : 'k6';
  if (!ALLOWED_LOAD_TOOLS.has(tool)) {
    throw new CliValidationError(`Unsupported --tool "${sanitizeBrief(tool, 32)}": expected k6 or vegeta`);
  }

  let targetUrl = opts.url !== undefined ? opts.url : opts.targetUrl;
  if (targetUrl === undefined) {
    if (dryRun) {
      targetUrl = 'http://127.0.0.1:8080';
    } else {
      throw new CliUsageError('Missing required flag --url for load');
    }
  }

  const rps = opts.rps !== undefined ? parseStrictIntRange(opts.rps, '--rps', 1, 10000) : undefined;
  const rawDuration = opts.duration !== undefined ? opts.duration : opts.durationSec;
  const durationSec = rawDuration !== undefined
    ? parseStrictIntRange(rawDuration, '--duration', 1, 300)
    : undefined;
  const method = opts.method !== undefined ? opts.method.trim().toUpperCase() : 'GET';
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new CliValidationError(`Unsupported --method "${sanitizeBrief(method, 16)}"`);
  }
  const timeoutMs = opts.timeoutMs !== undefined
    ? parseStrictIntRange(opts.timeoutMs, '--timeout-ms', 1000, 600000)
    : undefined;
  const seed = opts.seed !== undefined ? parseStrictUint32(opts.seed, '--seed') : DEFAULT_SEED;
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  try {
    return await runLocalLoadSpike({
      tool,
      targetUrl,
      ...(rps !== undefined ? { rps } : {}),
      ...(durationSec !== undefined ? { durationSec } : {}),
      method,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      seed,
      dryRun,
      outPath,
      cwd: ctx.cwd,
      env: ctx.env,
      maxBytes: MAX_JSON_PAYLOAD_BYTES,
    });
  } catch (err) {
    throw new CliValidationError(err && err.message ? err.message : String(err));
  }
}

async function handleDatasets(opts, ctx) {
  const rawAction = Array.isArray(opts._positionals) ? opts._positionals[0] : undefined;
  if (!rawAction || !rawAction.trim()) {
    throw new CliUsageError('Missing action for datasets: expected "status" or "query"', {
      subcommand: 'datasets',
      actions: [...ALLOWED_DATASET_ACTIONS],
    });
  }
  const action = rawAction.trim().toLowerCase();
  if (!ALLOWED_DATASET_ACTIONS.has(action)) {
    throw new CliUsageError(`Unknown datasets action "${sanitizeBrief(rawAction, 32)}": expected "status" or "query"`, {
      subcommand: 'datasets',
      actions: [...ALLOWED_DATASET_ACTIONS],
    });
  }

  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  if (action === 'status') {
    for (const [key, flag] of [
      ['slice', '--slice'],
      ['cve', '--cve'],
      ['cwe', '--cwe'],
      ['query', '--query'],
      ['limit', '--limit'],
      ['offset', '--offset'],
    ]) {
      if (opts[key] !== undefined) {
        throw new CliUsageError(`Flag ${flag} is only valid with "datasets query", not "datasets status"`, {
          subcommand: 'datasets',
        });
      }
    }

    try {
      const datasetId = opts.dataset !== undefined ? validateDatasetId(opts.dataset) : undefined;
      const statusRes = getDatasetStatus({
        ...(datasetId ? { datasetId } : {}),
        env: ctx.env,
      });
      const hasInvalid = Array.isArray(statusRes.datasets) && statusRes.datasets.some((d) => d && d.valid === false);
      const payload = {
        kind: 'datasets-status',
        status: hasInvalid ? 'FAULT' : 'BULLETPROOF',
        ...statusRes,
      };
      if (outPath) {
        writeAtomicNoFollow(outPath, JSON.stringify(payload, null, 2) + '\n', 'datasets status report', 0o600);
        payload.outPath = formatSafeCliOutPath(outPath, ctx.cwd);
      }
      return payload;
    } catch (err) {
      rethrowDomainError(err);
    }
  }

  // action === 'query'
  for (const [key, flag] of [
    ['dataset', '--dataset'],
    ['slice', '--slice'],
    ['cve', '--cve'],
    ['cwe', '--cwe'],
    ['query', '--query'],
  ]) {
    if (opts[key] !== undefined && !String(opts[key]).trim()) {
      throw new CliUsageError(`Invalid ${flag}: expected non-empty value`, { subcommand: 'datasets' });
    }
  }
  const limit = opts.limit !== undefined
    ? parseStrictIntRange(opts.limit, '--limit', 1, MAX_QUERY_LIMIT)
    : undefined;
  const offset = opts.offset !== undefined
    ? parseStrictIntRange(opts.offset, '--offset', 0, 1000000)
    : undefined;

  let datasetId;
  try {
    if (opts.dataset !== undefined) {
      datasetId = validateDatasetId(opts.dataset);
    } else if (
      opts.cve !== undefined ||
      (typeof opts.slice === 'string' && CISA_KEV_EPSS_SLICES.has(opts.slice.trim().toLowerCase()))
    ) {
      datasetId = 'cisa-kev-epss';
    } else {
      datasetId = 'adversarial-seclists-blns';
    }

    return queryDataset(datasetId, {
      ...(opts.slice !== undefined ? { slice: opts.slice } : {}),
      ...(opts.cve !== undefined ? { cve: opts.cve } : {}),
      ...(opts.cwe !== undefined ? { cwe: opts.cwe } : {}),
      ...(opts.query !== undefined ? { query: opts.query } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
      ...(outPath !== undefined ? { outPath } : {}),
      cwd: ctx.cwd,
      env: ctx.env,
      maxBytes: MAX_SUMMARY_BYTES,
      format: ctx.format,
    });
  } catch (err) {
    rethrowDomainError(err);
  }
}

async function handleSarifIntake(opts, ctx) {
  const sarifPath = Array.isArray(opts._positionals) ? opts._positionals[0] : undefined;
  if (!sarifPath || !sarifPath.trim()) {
    throw new CliUsageError('Missing required <sarif-path> argument for sarif-intake', {
      subcommand: 'sarif-intake',
    });
  }
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;

  try {
    return ingestSarifToInbox(sarifPath, {
      cwd: ctx.cwd,
      env: ctx.env,
      confirmedOnly: Boolean(opts.confirmedOnly),
      emitReproducers: Boolean(opts.emitReproducers),
      writeInbox: Boolean(opts.writeInbox),
      ...(outPath !== undefined ? { outPath } : {}),
      maxBytes: MAX_SUMMARY_BYTES,
      format: ctx.format,
    });
  } catch (err) {
    rethrowDomainError(err);
  }
}

async function handleAuditDiff(opts, ctx) {
  const hasFiles = Array.isArray(opts.files) && opts.files.length > 0;
  if (hasFiles && opts.base !== undefined) {
    throw new CliUsageError('Conflicting flags: --files and --base cannot both be set', {
      subcommand: 'audit-diff',
    });
  }
  if (opts.base !== undefined && !String(opts.base).trim()) {
    throw new CliUsageError('Invalid --base: expected non-empty git ref', { subcommand: 'audit-diff' });
  }
  const outPath = opts.out !== undefined ? parseOutFlagValue(opts.out, ctx.cwd) : undefined;
  const filesCsv = hasFiles ? opts.files.join(',') : undefined;
  if (hasFiles && !filesCsv.split(',').some((s) => s.trim())) {
    throw new CliUsageError('Invalid --files: expected non-empty comma-separated file list', {
      subcommand: 'audit-diff',
    });
  }

  try {
    return auditDiff({
      ...(filesCsv !== undefined ? { files: filesCsv } : {}),
      ...(opts.base !== undefined ? { base: opts.base } : {}),
      ...(outPath !== undefined ? { outPath } : {}),
      cwd: ctx.cwd,
      env: ctx.env,
      maxBytes: MAX_SUMMARY_BYTES,
      format: ctx.format,
    });
  } catch (err) {
    rethrowDomainError(err);
  }
}

const ALLOWED_UPDATE_ACTIONS = new Set(['status', 'check', 'config']);

async function handleUpdate(opts, ctx) {
  const rawAction = Array.isArray(opts._positionals) && opts._positionals[0]
    ? String(opts._positionals[0]).trim().toLowerCase()
    : 'status';
  if (!ALLOWED_UPDATE_ACTIONS.has(rawAction)) {
    throw new CliUsageError(
      `Invalid update action "${sanitizeBrief(rawAction, 32)}": expected status, check, or config`,
      { subcommand: 'update' }
    );
  }

  const harness = opts.harness !== undefined ? String(opts.harness).trim() : null;
  if (opts.harness !== undefined && !harness) {
    throw new CliUsageError('Invalid --harness: expected non-empty harness id', { subcommand: 'update' });
  }

  if (rawAction === 'status') {
    if (opts.enable || opts.disable || opts.toggle || opts.intervalHours !== undefined || opts.force || opts.checkOnly) {
      throw new CliUsageError('update status does not accept config/check flags', { subcommand: 'update' });
    }
    return getAutoUpdateStatusSummary({ env: ctx.env, harness });
  }

  if (rawAction === 'config') {
    if (opts.force || opts.checkOnly) {
      throw new CliUsageError('update config does not accept --force or --check-only', { subcommand: 'update' });
    }
    const modeCount = [opts.enable, opts.disable, opts.toggle].filter(Boolean).length;
    if (modeCount > 1) {
      throw new CliUsageError('Specify at most one of --enable, --disable, or --toggle', { subcommand: 'update' });
    }
    const patch = {};
    if (opts.enable) patch.enabled = true;
    if (opts.disable) patch.enabled = false;
    if (opts.toggle) patch.toggle = true;
    if (opts.intervalHours !== undefined) {
      try {
        patch.intervalHours = parseIntervalHours(opts.intervalHours);
      } catch (err) {
        throw new CliUsageError(err.message, { subcommand: 'update' });
      }
    }
    try {
      updateAutoUpdateConfig(patch, { env: ctx.env });
    } catch (err) {
      throw new CliValidationError(err && err.message ? err.message : String(err), null, 'UPDATE_CONFIG_ERROR', 1);
    }
    return getAutoUpdateStatusSummary({ env: ctx.env, harness });
  }

  // rawAction === 'check'
  if (opts.enable || opts.disable || opts.toggle || opts.intervalHours !== undefined) {
    throw new CliUsageError('update check does not accept config flags', { subcommand: 'update' });
  }
  return checkAndMaybeAutoUpdate({
    env: ctx.env,
    force: Boolean(opts.force),
    checkOnly: Boolean(opts.checkOnly),
    harness,
  });
}

const SUBCOMMAND_HANDLERS = new Map([
  ['fuzz', handleFuzz],
  ['race', handleRace],
  ['crash-sim', handleCrashSim],
  ['openapi', handleOpenapi],
  ['toxiproxy', handleToxiproxy],
  ['load', handleLoad],
  ['datasets', handleDatasets],
  ['sarif-intake', handleSarifIntake],
  ['audit-diff', handleAuditDiff],
  ['update', handleUpdate],
]);

/**
 * Executes the EdgeLord CLI with explicit argv and context, returning { exitCode, stdout, stderr, summary }.
 * Never mutates process.exit directly so callers and tests can run in-process or via subprocess.
 */
async function runCli(argv = [], options = {}) {
  const args = Array.isArray(argv) ? argv : [];
  const cwd = path.resolve(options.cwd || process.cwd());
  const env = options.env || process.env;

  for (const arg of args) {
    if (typeof arg !== 'string' || arg.includes('\0')) {
      const errObj = buildErrorPayload(new CliValidationError('Refusing NUL byte or non-string CLI argument'));
      return { exitCode: 2, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
    }
  }

  if (args.length === 0) {
    const errObj = buildErrorPayload(
      new CliUsageError('Missing subcommand. Run with --help for usage.', {
        subcommands: SUBCOMMAND_NAMES,
      })
    );
    return { exitCode: 2, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
  }

  const first = args[0];

  // Global --help / -h
  if (first === '--help' || first === '-h') {
    const rest = args.slice(1);
    let wantsJson = false;
    for (const tok of rest) {
      if (tok === '--json') {
        wantsJson = true;
      } else {
        const errObj = buildErrorPayload(
          new CliUsageError(`Unknown flag "${sanitizeBrief(tok, 48)}" alongside ${first}`)
        );
        return { exitCode: 2, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
      }
    }
    if (wantsJson) {
      const helpPayload = {
        name: 'edgelord-chaos',
        version: readPackageVersion(),
        subcommands: SUBCOMMAND_NAMES,
        maxSummaryBytes: MAX_SUMMARY_BYTES,
      };
      return { exitCode: 0, stdout: serializeBoundedJson(helpPayload), stderr: '', summary: helpPayload };
    }
    return { exitCode: 0, stdout: formatRootHelpText(), stderr: '', summary: null };
  }

  // Global --version / -v
  if (first === '--version' || first === '-v') {
    const rest = args.slice(1);
    let wantsJson = false;
    for (const tok of rest) {
      if (tok === '--json') {
        wantsJson = true;
      } else {
        const errObj = buildErrorPayload(
          new CliUsageError(`Unknown flag "${sanitizeBrief(tok, 48)}" alongside ${first}`)
        );
        return { exitCode: 2, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
      }
    }
    const version = readPackageVersion();
    if (wantsJson) {
      const payload = { name: 'edgelord-chaos', version };
      return { exitCode: 0, stdout: serializeBoundedJson(payload), stderr: '', summary: payload };
    }
    return { exitCode: 0, stdout: `edgelord-chaos ${version}\n`, stderr: '', summary: null };
  }

  // Unknown leading flag before subcommand
  if (first.startsWith('-')) {
    const errObj = buildErrorPayload(
      new CliUsageError(`Unknown global flag: ${sanitizeBrief(first, 48)}`, {
        subcommands: SUBCOMMAND_NAMES,
      })
    );
    return { exitCode: 2, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
  }

  // Subcommand lookup via Map (immune to Object.prototype keys like __proto__/constructor/toString)
  const handler = SUBCOMMAND_HANDLERS.get(first);
  if (!handler) {
    const errObj = buildErrorPayload(
      new CliUsageError(`Unknown subcommand: ${sanitizeBrief(first, 48)}`, {
        subcommands: SUBCOMMAND_NAMES,
      })
    );
    return { exitCode: 2, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
  }

  let parsedOpts;
  let outputFormat;
  try {
    parsedOpts = parseSubcommandArgs(first, args.slice(1));
    outputFormat = resolveOutputFormat({
      format: parsedOpts.format,
      toon: parsedOpts.toon === true,
      json: parsedOpts.json === true,
      defaultFormat: 'json',
    });
  } catch (err) {
    const wrapped = err instanceof ToonFormatError ? new CliUsageError(err.message) : err;
    const errObj = buildErrorPayload(wrapped, { subcommand: first });
    const code = wrapped && typeof wrapped.exitCode === 'number' ? wrapped.exitCode : 2;
    return { exitCode: code, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
  }

  if (parsedOpts.help === true) {
    if (parsedOpts.json === true || outputFormat === 'toon') {
      const spec = SUBCOMMAND_SPECS.get(first);
      const helpPayload = {
        subcommand: first,
        summary: spec.summary,
        usage: spec.usage,
        allowedFlags: [...spec.flags.keys()],
      };
      const out = outputFormat === 'toon'
        ? serializeBoundedToon(helpPayload, MAX_SUMMARY_BYTES)
        : serializeBoundedJson(helpPayload, MAX_SUMMARY_BYTES);
      return { exitCode: 0, stdout: out, stderr: '', summary: helpPayload };
    }
    return { exitCode: 0, stdout: formatSubcommandHelpText(first), stderr: '', summary: null };
  }

  try {
    const summary = await handler(parsedOpts, { cwd, env, format: outputFormat });
    if (first === 'update' && parsedOpts.background === true) {
      const exitCode = summary && summary.ok === false ? 1 : 0;
      return { exitCode, stdout: '', stderr: '', summary };
    }
    const stdout = outputFormat === 'toon'
      ? serializeBoundedToon(summary, MAX_SUMMARY_BYTES)
      : serializeBoundedJson(summary, MAX_SUMMARY_BYTES);
    const exitCode = (summary && (summary.status === 'FAULT' || summary.ok === false)) ? 1 : 0;
    return { exitCode, stdout, stderr: '', summary };
  } catch (err) {
    const exitCode = err && typeof err.exitCode === 'number' ? err.exitCode : 1;
    const errObj = buildErrorPayload(err, { subcommand: first });
    return { exitCode, stdout: '', stderr: serializeBoundedJson(errObj), summary: null };
  }
}

async function main() {
  const result = await runCli(process.argv.slice(2), {
    cwd: process.cwd(),
    env: process.env,
  });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exitCode = result.exitCode;
}

if (require.main === module) {
  main().catch((err) => {
    const errObj = buildErrorPayload(err);
    process.stderr.write(serializeBoundedJson(errObj));
    process.exitCode = 1;
  });
}

module.exports = {
  MAX_SUMMARY_BYTES,
  SUBCOMMAND_NAMES,
  CliUsageError,
  CliValidationError,
  parseSubcommandArgs,
  serializeBoundedJson,
  serializeBoundedToon,
  runCli,
};
