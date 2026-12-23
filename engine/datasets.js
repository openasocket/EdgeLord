'use strict';
// Offline, SHA-256-verified dataset consumer for EdgeLord (Ruckus Ron / Ronica).
// Pure Node >= 18 stdlib; zero external dependencies; zero outbound network I/O (--enclave safe).
// Reuses lib/fs-safe.js (resolveCrewConfigDir, assertNoAncestorSymlinks, readRegularBufferBounded,
// writeAtomicNoFollow, parsePlainJsonObject), hooks/corpus.js, and hooks/campaign.js.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const {
  resolveCrewConfigDir,
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  assertNotProtectedOutputPath,
  readRegularBufferBounded,
  writeAtomicNoFollow,
  parsePlainJsonObject,
} = require('../lib/fs-safe');
const { CATEGORIES } = require('../hooks/corpus');
const { stripInvisibleChars, sanitizeText, findSensitiveViolation } = require('../hooks/campaign');
const { hasPathDlpViolation, findSecret, findSourceDlpViolation } = require('../hooks/guard');
const { parseOutputFormatFlag } = require('./toon-format');

const MAX_DATASET_QUERY_BYTES = 8192;
const MAX_POINTER_BYTES = 16 * 1024;
const DEFAULT_QUERY_LIMIT = 20;
const MAX_QUERY_LIMIT = 100;
const MAX_QUERY_STRING_BYTES = 512;
const MAX_RECORD_STRING_BYTES = 240;
const MAX_RECORD_DEPTH = 4;
const MAX_RECORD_ARRAY_ITEMS = 16;
const MAX_RECORD_OBJECT_KEYS = 20;
const MAX_MANIFEST_FILES = 32;

const DATASET_CURRENT_POINTER_FILENAME = 'current.json';
const DATASET_BUNDLE_FILENAME = 'bundle.json';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const WINDOWS_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;
const DATASET_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const DATASET_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_PATH_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,7}$/;
const CWE_ID_RE = /^CWE-\d{1,5}$/;

// Strips Crew wire tags and untrusted prompt frames from untrusted offline bundle records.
const WIRE_TAG_RE =
  /\[(?:CREW|EDGELORD|RAINMAKER|NECKBEARD|PROPELLERHEAD|HIPSTER|REDLINE|INFRASMITH|TINFOIL|HEADHONCHO|PACEMAKER|DEALMAKER|CLOUTCHASER|STORYTELLER|MEASUREUP|USERCHAMP)-[A-Z0-9_-]{1,64}(?:[^A-Z0-9_\]-][^\]]{0,512})?\]|<\/?untrusted_[a-z0-9_-]{1,64}(?:[^a-z0-9_>-][^>]{0,512})?>/gi;

function stripAllInvisible(str) {
  return stripInvisibleChars(String(str || '')).replace(/[\u2028\u2029]/g, ' ');
}

function safePrimitiveString(val) {
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return '';
}

function safeFiniteNumber(val) {
  if (typeof val === 'number') return Number.isFinite(val) ? val : null;
  if (typeof val === 'string' && val.trim() !== '') {
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function hasAnySensitivePathLeak(p) {
  const s = String(p || '');
  return Boolean(findSensitiveViolation(s) || findSecret(s, 'full') || findSourceDlpViolation(s) || hasPathDlpViolation(s));
}

const MAX_DATASET_WALK_NODES = 4096;

function hasSensitiveStringLeaf(val, depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 8 || val === null || val === undefined || state.nodes >= MAX_DATASET_WALK_NODES) return false;
  state.nodes += 1;
  if (typeof val === 'string') {
    return hasAnySensitivePathLeak(val);
  }
  if (typeof val === 'object') {
    if (seen.has(val)) return false;
    seen.add(val);
    if (Array.isArray(val)) {
      for (const item of val) {
        if (state.nodes >= MAX_DATASET_WALK_NODES) break;
        if (hasSensitiveStringLeaf(item, depth + 1, seen, state)) return true;
      }
      return false;
    }
    for (const k of Object.keys(val)) {
      if (state.nodes >= MAX_DATASET_WALK_NODES) break;
      if (hasSensitiveStringLeaf(val[k], depth + 1, seen, state)) return true;
    }
  }
  return false;
}

const ADVERSARIAL_SLICES = Object.freeze([
  'seclists',
  'payloads-all-the-things',
  'blns',
  'unicode-confusables',
  'owasp-asvs-v5',
  'mitre-cwe-top25',
]);

const ADVERSARIAL_SLICE_SET = new Set(ADVERSARIAL_SLICES);

const DATASET_CATALOG = Object.freeze({
  'adversarial-seclists-blns': Object.freeze({
    id: 'adversarial-seclists-blns',
    maxBytes: 16 * 1024 * 1024,
    slices: ADVERSARIAL_SLICES,
    syncHint: 'crew datasets sync --dataset adversarial-seclists-blns',
  }),
  'cisa-kev-epss': Object.freeze({
    id: 'cisa-kev-epss',
    maxBytes: 32 * 1024 * 1024,
    slices: Object.freeze(['kev', 'epss', 'cve', 'cwe']),
    syncHint: 'crew datasets sync --dataset cisa-kev-epss',
  }),
});

const SUPPORTED_DATASET_IDS = Object.freeze(Object.keys(DATASET_CATALOG));

// Compact built-in fallback probes (< 2 KiB total) used ONLY when datasets are not yet synced.
const BUILTIN_UNICODE_PROBES = Object.freeze([
  Object.freeze({ id: 'bidi-rlo', slice: 'unicode-confusables', class: 'trojan-source', vector: 'safe\u202Etxt.exe\u202C' }),
  Object.freeze({ id: 'bidi-lri-pdi', slice: 'unicode-confusables', class: 'trojan-source', vector: 'if (role !== \u2066"admin"\u2069) return;' }),
  Object.freeze({ id: 'zwsp-split', slice: 'unicode-confusables', class: 'zero-width', vector: 'ad\u200Bmin' }),
  Object.freeze({ id: 'zwj-bypass', slice: 'unicode-confusables', class: 'zero-width', vector: '..\u200D/..\u200D/.env' }),
  Object.freeze({ id: 'bom-prefix', slice: 'unicode-confusables', class: 'zero-width', vector: '\uFEFF__proto__' }),
  Object.freeze({ id: 'fullwidth-dot-slash', slice: 'unicode-confusables', class: 'homoglyph', vector: '\uFF0E\uFF0E\uFF0Fetc/passwd' }),
  Object.freeze({ id: 'div-slash-confusable', slice: 'unicode-confusables', class: 'homoglyph', vector: '..\u2215..\u2215.env' }),
  Object.freeze({ id: 'cyrillic-a-homoglyph', slice: 'unicode-confusables', class: 'homoglyph', vector: '\u0430dmin' }),
]);

const BUILTIN_ASVS_STUB = Object.freeze([
  Object.freeze({ id: 'ASVS-V2.1', slice: 'owasp-asvs-v5', asvsId: 'V2.1', level: 1, title: 'Authentication & session boundary checks' }),
  Object.freeze({ id: 'ASVS-V4.1', slice: 'owasp-asvs-v5', asvsId: 'V4.1', level: 1, title: 'Tenant-scoped access control / IDOR checks' }),
  Object.freeze({ id: 'ASVS-V5.3', slice: 'owasp-asvs-v5', asvsId: 'V5.3', level: 1, title: 'Output encoding & injection prevention' }),
  Object.freeze({ id: 'ASVS-V12.3', slice: 'owasp-asvs-v5', asvsId: 'V12.3', level: 1, title: 'File path containment & symlink rejection' }),
]);

const BUILTIN_CWE_TOP25_STUB = Object.freeze([
  Object.freeze({ id: 'CWE-79', slice: 'mitre-cwe-top25', cwe: 'CWE-79', rank: 1, title: 'Cross-site Scripting (XSS)' }),
  Object.freeze({ id: 'CWE-787', slice: 'mitre-cwe-top25', cwe: 'CWE-787', rank: 2, title: 'Out-of-bounds Write' }),
  Object.freeze({ id: 'CWE-89', slice: 'mitre-cwe-top25', cwe: 'CWE-89', rank: 3, title: 'SQL Injection' }),
  Object.freeze({ id: 'CWE-78', slice: 'mitre-cwe-top25', cwe: 'CWE-78', rank: 7, title: 'OS Command Injection' }),
  Object.freeze({ id: 'CWE-22', slice: 'mitre-cwe-top25', cwe: 'CWE-22', rank: 8, title: 'Path Traversal' }),
  Object.freeze({ id: 'CWE-287', slice: 'mitre-cwe-top25', cwe: 'CWE-287', rank: 13, title: 'Improper Authentication' }),
  Object.freeze({ id: 'CWE-918', slice: 'mitre-cwe-top25', cwe: 'CWE-918', rank: 19, title: 'Server-Side Request Forgery (SSRF)' }),
]);

class DatasetError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = 'DatasetError';
    this.code = code;
    this.details = details;
  }
}

function hasOwn(obj, key) {
  return Boolean(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

function hasParentTraversalSegment(rawPath) {
  const parts = String(rawPath || '').split(/[\\/]+/);
  return parts.includes('..');
}

function isUncPath(rawPath) {
  const s = String(rawPath || '');
  return /^\\\\[^\\]/.test(s) || /^\/\/[^/]/.test(s);
}

function truncateUtf8(str, maxBytes) {
  const s = String(str == null ? '' : str);
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return { text: s, truncated: false };
  if (maxBytes <= 0) return { text: '', truncated: s.length > 0 };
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
  return { text: s.slice(0, cut), truncated: true };
}

function sanitizeDatasetString(raw, maxBytes = MAX_RECORD_STRING_BYTES, options = {}) {
  const preserveUnicode = options.preserveUnicode === true;
  let s = safePrimitiveString(raw);
  if (s.includes('\0')) {
    s = s.replace(/\0/g, '\\u0000');
  }
  if (!preserveUnicode) {
    s = stripAllInvisible(s);
  } else {
    const deobfuscated = stripAllInvisible(s);
    WIRE_TAG_RE.lastIndex = 0;
    if (WIRE_TAG_RE.test(deobfuscated)) {
      WIRE_TAG_RE.lastIndex = 0;
      s = deobfuscated.replace(WIRE_TAG_RE, '[wire-tag-redacted]');
    }
    WIRE_TAG_RE.lastIndex = 0;
  }
  s = s.replace(WIRE_TAG_RE, '[wire-tag-redacted]');

  if (findSensitiveViolation(s)) {
    let scrubbed = sanitizeText(s, maxBytes * 2);
    if (findSensitiveViolation(scrubbed)) {
      scrubbed = scrubbed.replace(/[A-Za-z0-9+/_-]{12,}={0,2}/g, (tok) =>
        findSensitiveViolation(tok) ? '[redacted]' : tok
      );
      scrubbed = sanitizeText(scrubbed, maxBytes * 2);
      if (findSensitiveViolation(scrubbed)) {
        scrubbed = '[redacted]';
      }
    }
    s = scrubbed;
  } else if (!preserveUnicode) {
    s = s.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  }

  // Re-strip wire tags after sanitizeText in case percent/unicode decoding reconstructed a wire tag.
  if (!preserveUnicode) {
    s = stripAllInvisible(s);
  } else {
    const deobfuscatedPost = stripAllInvisible(s);
    WIRE_TAG_RE.lastIndex = 0;
    if (WIRE_TAG_RE.test(deobfuscatedPost)) {
      WIRE_TAG_RE.lastIndex = 0;
      s = deobfuscatedPost.replace(WIRE_TAG_RE, '[wire-tag-redacted]');
    }
    WIRE_TAG_RE.lastIndex = 0;
  }
  s = s.replace(WIRE_TAG_RE, '[wire-tag-redacted]');

  const trimmed = truncateUtf8(s, maxBytes);
  if (hasAnySensitivePathLeak(trimmed.text)) {
    return '[redacted]';
  }
  return trimmed.text;
}

function sanitizeRecordValue(value, depth = 0, keyHint = '', seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > MAX_RECORD_DEPTH || state.nodes >= MAX_DATASET_WALK_NODES) return '[truncated]';
  state.nodes += 1;
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') {
    const preserveUnicode = keyHint === 'vector' || keyHint === 'payload' || keyHint === 'probe';
    return sanitizeDatasetString(value, MAX_RECORD_STRING_BYTES, { preserveUnicode });
  }
  if (typeof value === 'object') {
    if (seen.has(value)) return '[circular]';
    seen.add(value);
    if (Array.isArray(value)) {
      return value
        .slice(0, MAX_RECORD_ARRAY_ITEMS)
        .map((item) => sanitizeRecordValue(item, depth + 1, keyHint, seen, state));
    }
    const out = {};
    let count = 0;
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      if (count >= MAX_RECORD_OBJECT_KEYS || state.nodes >= MAX_DATASET_WALK_NODES) break;
      const val = value[key];
      if (val === undefined) continue;
      const cleanKey = sanitizeDatasetString(key, 64);
      if (!cleanKey || FORBIDDEN_KEYS.has(cleanKey)) continue;
      out[cleanKey] = sanitizeRecordValue(val, depth + 1, cleanKey, seen, state);
      count += 1;
    }
    return out;
  }
  return sanitizeDatasetString(String(value), 120);
}

function validateDatasetId(rawId) {
  if (typeof rawId !== 'string' || !rawId.trim()) {
    throw new DatasetError('INVALID_DATASET_ID', 'Dataset ID must be a non-empty string');
  }
  const id = rawId.trim();
  if (id.includes('\0') || id.includes('..') || /[\\/:]/.test(id)) {
    throw new DatasetError('PATH_TRAVERSAL', `Rejected unsafe dataset ID: ${sanitizeDatasetString(id, 64)}`);
  }
  if (!DATASET_ID_RE.test(id) || WINDOWS_RESERVED_RE.test(id)) {
    throw new DatasetError('INVALID_DATASET_ID', `Invalid dataset ID syntax: ${sanitizeDatasetString(id, 64)}`);
  }
  if (!hasOwn(DATASET_CATALOG, id)) {
    throw new DatasetError(
      'UNKNOWN_DATASET',
      `Unsupported dataset '${id}' (supported: ${SUPPORTED_DATASET_IDS.join(', ')})`
    );
  }
  return id;
}

function validateDatasetVersion(rawVersion) {
  if (typeof rawVersion !== 'string' || !rawVersion.trim()) {
    throw new DatasetError('INVALID_VERSION', 'Dataset version must be a non-empty string');
  }
  const version = rawVersion.trim();
  if (version.includes('\0') || version.includes('..') || /[\\/:]/.test(version)) {
    throw new DatasetError('PATH_TRAVERSAL', 'Rejected unsafe dataset version');
  }
  if (
    !DATASET_VERSION_RE.test(version) ||
    version.endsWith('.') ||
    WINDOWS_RESERVED_RE.test(version)
  ) {
    throw new DatasetError('INVALID_VERSION', `Invalid dataset version: ${sanitizeDatasetString(version, 64)}`);
  }
  return version;
}

function validateRelativeBundlePath(rawRelPath, label = 'bundleFile') {
  if (typeof rawRelPath !== 'string' || !rawRelPath.trim()) {
    throw new DatasetError('INVALID_MANIFEST', `Missing ${label} in dataset manifest`);
  }
  const rel = rawRelPath.trim();
  if (
    rel.includes('\0') ||
    rel.includes('\\') ||
    rel.includes(':') ||
    rel.startsWith('/') ||
    /%2e|%2f|%5c/i.test(rel)
  ) {
    throw new DatasetError('PATH_TRAVERSAL', `Rejected unsafe ${label} path in dataset manifest`);
  }
  const segments = rel.split('/');
  if (segments.length === 0 || segments.length > 4) {
    throw new DatasetError('PATH_TRAVERSAL', `Rejected invalid ${label} path depth in dataset manifest`);
  }
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..' || seg.includes('..')) {
      throw new DatasetError('PATH_TRAVERSAL', `Path traversal rejected in ${label}`);
    }
    if (!SAFE_PATH_SEGMENT_RE.test(seg) || WINDOWS_RESERVED_RE.test(seg)) {
      throw new DatasetError('INVALID_MANIFEST', `Rejected invalid path segment in ${label}`);
    }
  }
  return segments.join('/');
}

function validateSha256Hex(rawDigest) {
  if (typeof rawDigest !== 'string') {
    throw new DatasetError('INVALID_SHA256', 'Manifest SHA-256 digest must be a 64-character hex string');
  }
  const trimmed = rawDigest.trim();
  if (!SHA256_HEX_RE.test(trimmed)) {
    throw new DatasetError('INVALID_SHA256', 'Manifest SHA-256 digest must be 64 ASCII hex characters');
  }
  return trimmed.toLowerCase();
}

function verifySha256ConstantTime(expectedHex, rawBuffer) {
  const normalizedExpected = validateSha256Hex(expectedHex);
  const expectedBuf = Buffer.from(normalizedExpected, 'hex');
  const actualBuf = crypto.createHash('sha256').update(rawBuffer).digest();
  const actualHex = actualBuf.toString('hex');
  const valid =
    expectedBuf.length === 32 &&
    actualBuf.length === 32 &&
    crypto.timingSafeEqual(expectedBuf, actualBuf);
  return { valid, expectedHex: normalizedExpected, actualHex };
}

function normalizeCveId(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const s = String(raw).trim().toUpperCase();
  if (!CVE_ID_RE.test(s)) {
    throw new DatasetError('INVALID_QUERY', `Invalid CVE identifier: ${sanitizeDatasetString(s, 48)}`);
  }
  return s;
}

function normalizeCweId(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  let s = String(raw).trim().toUpperCase();
  if (/^\d{1,5}$/.test(s)) s = `CWE-${s}`;
  if (!CWE_ID_RE.test(s)) {
    throw new DatasetError('INVALID_QUERY', `Invalid CWE identifier: ${sanitizeDatasetString(s, 48)}`);
  }
  return s;
}

function wrapFsSafetyError(err, fallbackCode = 'INVALID_PATH') {
  if (err instanceof DatasetError) return err;
  const msg = String((err && err.message) || err || 'Filesystem safety violation');
  if (/symlink/i.test(msg) || (err && err.code === 'ELOOP')) {
    return new DatasetError('SYMLINK_REJECTED', sanitizeDatasetString(msg, 180));
  }
  if (/exceeds .* limit/i.test(msg)) {
    return new DatasetError('BUNDLE_TOO_LARGE', sanitizeDatasetString(msg, 180));
  }
  return new DatasetError(fallbackCode, sanitizeDatasetString(msg, 180));
}

function assertContainedRealpath(baseDir, targetPath, label) {
  const rel = path.relative(baseDir, targetPath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new DatasetError('PATH_TRAVERSAL', `Path escapes dataset root at ${label}`);
  }
  const realBase = fs.realpathSync(baseDir);
  const realTarget = fs.realpathSync(targetPath);
  const realRel = path.relative(realBase, realTarget);
  if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
    throw new DatasetError('SYMLINK_REJECTED', `Resolved path escapes dataset root at ${label}`);
  }
  return realTarget;
}

/**
 * Resolves the canonical offline datasets store root ($CREW_CONFIG_DIR/datasets)
 * without creating directories. Rejects path traversal, NUL bytes, and symlinks fail-closed.
 */
function resolveDatasetsRoot(env = process.env, opts = {}) {
  const safeEnv = env || process.env;
  let root;

  if (opts && opts.datasetsRoot !== undefined && opts.datasetsRoot !== null) {
    if (typeof opts.datasetsRoot !== 'string' || !opts.datasetsRoot.trim()) {
      throw new DatasetError('INVALID_PATH', 'datasetsRoot must be a non-empty string');
    }
    const rawRoot = opts.datasetsRoot.trim();
    if (rawRoot.includes('\0') || isUncPath(rawRoot) || hasParentTraversalSegment(rawRoot)) {
      throw new DatasetError('PATH_TRAVERSAL', 'datasetsRoot contains forbidden traversal, NUL, or UNC prefix');
    }
    root = path.resolve(rawRoot);
  } else {
    const rawCrewDir = typeof safeEnv.CREW_CONFIG_DIR === 'string' ? safeEnv.CREW_CONFIG_DIR.trim() : '';
    if (rawCrewDir) {
      if (rawCrewDir.includes('\0') || isUncPath(rawCrewDir) || hasParentTraversalSegment(rawCrewDir)) {
        throw new DatasetError('PATH_TRAVERSAL', 'CREW_CONFIG_DIR contains forbidden traversal, NUL, or UNC prefix');
      }
    }
    root = path.join(resolveCrewConfigDir(safeEnv), 'datasets');
  }

  let st = null;
  try {
    assertNoAncestorSymlinks(root, 'datasets root');
    st = assertNotSymlinkIfExists(root, 'datasets root');
  } catch (err) {
    throw wrapFsSafetyError(err, 'INVALID_PATH');
  }

  if (st && !st.isDirectory()) {
    throw new DatasetError('INVALID_PATH', 'Datasets root exists but is not a directory');
  }

  let realRoot = null;
  if (st) {
    try {
      realRoot = fs.realpathSync(root);
    } catch (err) {
      throw wrapFsSafetyError(err, 'INVALID_PATH');
    }
  }

  return {
    root,
    exists: Boolean(st),
    realRoot,
  };
}

function parseManifestEntries(datasetId, pointer) {
  if (pointer.schemaVersion !== undefined && pointer.schemaVersion !== 1) {
    throw new DatasetError(
      'INVALID_MANIFEST',
      `Unsupported current.json schemaVersion for '${datasetId}'`
    );
  }
  const declaredId = pointer.id !== undefined ? pointer.id : pointer.datasetId;
  if (typeof declaredId !== 'string' || declaredId.trim() !== datasetId) {
    throw new DatasetError(
      'INVALID_MANIFEST',
      `Manifest id mismatch for '${datasetId}'`
    );
  }

  const version = pointer.version !== undefined ? validateDatasetVersion(pointer.version) : null;
  const entries = [];

  // Layout 1: canonical `crew datasets` single-bundle current.json (`bundleFile` + `sha256`).
  if (pointer.sha256 !== undefined || pointer.bundleFile !== undefined || pointer.file !== undefined) {
    const rawBundleFile =
      pointer.bundleFile !== undefined
        ? pointer.bundleFile
        : pointer.file !== undefined
          ? pointer.file
          : DATASET_BUNDLE_FILENAME;
    const relFile = validateRelativeBundlePath(rawBundleFile, 'bundleFile');
    const sha256 = validateSha256Hex(pointer.sha256);
    let expectedBytes = null;
    if (pointer.bytes !== undefined) {
      if (!Number.isInteger(pointer.bytes) || pointer.bytes <= 0) {
        throw new DatasetError('INVALID_MANIFEST', 'Manifest bytes must be a positive integer');
      }
      expectedBytes = pointer.bytes;
    }
    const targetRel = version && !relFile.includes('/') ? `${version}/${relFile}` : relFile;
    entries.push({
      relPath: targetRel,
      sha256,
      bytes: expectedBytes,
      slice: null,
    });
  }

  // Layout 2: multi-file manifest (`files` array/object or `slices` object with per-file `sha256`).
  const addSubEntry = (fileSpec, fallbackSlice = null, fallbackPath = null) => {
    if (entries.length >= MAX_MANIFEST_FILES) {
      throw new DatasetError('INVALID_MANIFEST', `Manifest exceeds max ${MAX_MANIFEST_FILES} bundle files`);
    }
    if (!fileSpec || typeof fileSpec !== 'object' || Array.isArray(fileSpec)) {
      throw new DatasetError('INVALID_MANIFEST', 'Invalid file entry in dataset manifest');
    }
    const rawPath = fileSpec.path || fileSpec.file || fileSpec.bundleFile || fallbackPath;
    const relFile = validateRelativeBundlePath(rawPath, 'manifest file');
    const sha256 = validateSha256Hex(fileSpec.sha256);
    let expectedBytes = null;
    if (fileSpec.bytes !== undefined) {
      if (!Number.isInteger(fileSpec.bytes) || fileSpec.bytes <= 0) {
        throw new DatasetError('INVALID_MANIFEST', 'Manifest entry bytes must be a positive integer');
      }
      expectedBytes = fileSpec.bytes;
    }
    const entryVersion =
      fileSpec.version !== undefined ? validateDatasetVersion(fileSpec.version) : version;
    const targetRel = entryVersion && !relFile.includes('/') ? `${entryVersion}/${relFile}` : relFile;
    entries.push({
      relPath: targetRel,
      sha256,
      bytes: expectedBytes,
      slice: typeof fileSpec.slice === 'string' && fileSpec.slice.trim()
        ? fileSpec.slice.trim().toLowerCase()
        : fallbackSlice,
    });
  };

  if (Array.isArray(pointer.files)) {
    for (const item of pointer.files) addSubEntry(item, null, null);
  } else if (pointer.files && typeof pointer.files === 'object') {
    for (const [k, v] of Object.entries(pointer.files)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      if (typeof v === 'string') {
        addSubEntry({ path: k, sha256: v }, null, k);
      } else {
        addSubEntry(v, null, k);
      }
    }
  }

  if (pointer.slices && typeof pointer.slices === 'object' && !Array.isArray(pointer.slices)) {
    for (const [sliceKey, v] of Object.entries(pointer.slices)) {
      if (FORBIDDEN_KEYS.has(sliceKey)) continue;
      addSubEntry(v, sliceKey.trim().toLowerCase(), null);
    }
  }

  if (entries.length === 0) {
    throw new DatasetError(
      'INVALID_MANIFEST',
      `Manifest for '${datasetId}' must declare a verified SHA-256 bundle or file list`
    );
  }

  return { version: version || 'custom', entries };
}

function readAndVerifyManifestFile(datasetDir, entry, maxBytes) {
  const candidatePath = path.resolve(datasetDir, entry.relPath);
  const relCheck = path.relative(datasetDir, candidatePath);
  if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    throw new DatasetError('PATH_TRAVERSAL', `Bundle file escapes dataset directory: ${entry.relPath}`);
  }

  let rawBuf;
  try {
    assertNoAncestorSymlinks(candidatePath, 'dataset bundle file');
    const st = assertNotSymlinkIfExists(candidatePath, 'dataset bundle file');
    if (!st) {
      throw new DatasetError('INVALID_MANIFEST', `Referenced bundle file is missing: ${entry.relPath}`);
    }
    assertContainedRealpath(datasetDir, candidatePath, 'dataset bundle file');
    rawBuf = readRegularBufferBounded(candidatePath, maxBytes, 'dataset bundle file');
  } catch (err) {
    throw wrapFsSafetyError(err, 'INVALID_BUNDLE');
  }

  if (rawBuf.length === 0) {
    throw new DatasetError('INVALID_BUNDLE', `Bundle file is empty: ${entry.relPath}`);
  }
  if (entry.bytes !== null && rawBuf.length !== entry.bytes) {
    throw new DatasetError(
      'SIZE_MISMATCH',
      `Bundle byte count (${rawBuf.length}) does not match manifest (${entry.bytes})`
    );
  }

  const check = verifySha256ConstantTime(entry.sha256, rawBuf);
  if (!check.valid) {
    throw new DatasetError(
      'CHECKSUM_MISMATCH',
      `SHA-256 verification failed for '${entry.relPath}' (expected ${check.expectedHex}, got ${check.actualHex})`
    );
  }

  return { rawBuf, sha256: check.actualHex };
}

function parseVerifiedBundleContent(entry, rawBuf) {
  const text = rawBuf.toString('utf8');
  const ext = path.extname(entry.relPath).toLowerCase();

  if (ext === '.jsonl' || ext === '.ndjson') {
    const records = [];
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        records.push(JSON.parse(trimmed));
      } catch (err) {
        throw new DatasetError('INVALID_BUNDLE', `Malformed JSONL in '${entry.relPath}': ${err.message}`);
      }
    }
    return { kind: 'records', records, sliceHint: entry.slice };
  }

  if (ext === '.txt') {
    const records = [];
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (entry.slice === 'unicode-confusables' && trimmed.includes(';')) {
        const parts = trimmed.split(';').map((p) => p.trim());
        records.push({
          id: `confusable-${i + 1}`,
          slice: 'unicode-confusables',
          sourceCodepoints: parts[0] || '',
          targetCodepoints: parts[1] || '',
          mappingType: parts[2] || 'MA',
        });
      } else {
        records.push({
          id: `${entry.slice || 'line'}-${i + 1}`,
          slice: entry.slice || 'blns',
          vector: line,
        });
      }
    }
    return { kind: 'records', records, sliceHint: entry.slice };
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new DatasetError('INVALID_BUNDLE', `Malformed JSON in '${entry.relPath}': ${err.message}`);
  }
  if (parsed === null || (typeof parsed !== 'object')) {
    throw new DatasetError('INVALID_BUNDLE', `Expected JSON object or array in '${entry.relPath}'`);
  }
  return { kind: 'json', parsed, sliceHint: entry.slice };
}

/**
 * Loads and SHA-256-verifies an installed offline dataset from $CREW_CONFIG_DIR/datasets/<id>/.
 * Returns `{ synced: false, source: 'builtin-fallback', ... }` strictly on ENOENT (not synced yet).
 * Fails closed (throws DatasetError) on symlinks, traversal, invalid manifest, or SHA-256 mismatch.
 */
function loadVerifiedDataset(datasetId, opts = {}) {
  const id = validateDatasetId(datasetId);
  const spec = DATASET_CATALOG[id];
  const env = (opts && opts.env) || process.env;
  const rootInfo = resolveDatasetsRoot(env, opts);

  if (!rootInfo.exists) {
    return {
      datasetId: id,
      synced: false,
      source: 'builtin-fallback',
      version: null,
      sha256: null,
      bytes: 0,
      syncHint: spec.syncHint,
      bundles: [],
    };
  }

  const datasetDir = path.join(rootInfo.root, id);
  let dsStat = null;
  try {
    assertNoAncestorSymlinks(datasetDir, 'dataset directory');
    dsStat = assertNotSymlinkIfExists(datasetDir, 'dataset directory');
  } catch (err) {
    throw wrapFsSafetyError(err, 'INVALID_PATH');
  }

  if (!dsStat) {
    return {
      datasetId: id,
      synced: false,
      source: 'builtin-fallback',
      version: null,
      sha256: null,
      bytes: 0,
      syncHint: spec.syncHint,
      bundles: [],
    };
  }
  if (!dsStat.isDirectory()) {
    throw new DatasetError('INVALID_PATH', `Dataset entry '${id}' is not a directory`);
  }
  try {
    assertContainedRealpath(rootInfo.root, datasetDir, 'dataset directory');
  } catch (err) {
    throw wrapFsSafetyError(err, 'PATH_TRAVERSAL');
  }

  const pointerPath = path.join(datasetDir, DATASET_CURRENT_POINTER_FILENAME);
  let pointerStat = null;
  try {
    assertNoAncestorSymlinks(pointerPath, 'dataset current.json');
    pointerStat = assertNotSymlinkIfExists(pointerPath, 'dataset current.json');
  } catch (err) {
    throw wrapFsSafetyError(err, 'INVALID_PATH');
  }

  if (!pointerStat) {
    return {
      datasetId: id,
      synced: false,
      source: 'builtin-fallback',
      version: null,
      sha256: null,
      bytes: 0,
      syncHint: spec.syncHint,
      bundles: [],
    };
  }
  try {
    assertContainedRealpath(datasetDir, pointerPath, 'dataset current.json');
  } catch (err) {
    throw wrapFsSafetyError(err, 'PATH_TRAVERSAL');
  }

  let pointerRaw;
  try {
    pointerRaw = readRegularBufferBounded(pointerPath, MAX_POINTER_BYTES, 'dataset current.json').toString('utf8');
  } catch (err) {
    throw wrapFsSafetyError(err, 'INVALID_MANIFEST');
  }

  let pointer;
  try {
    pointer = parsePlainJsonObject(pointerRaw, 'dataset current.json');
  } catch (err) {
    throw new DatasetError('INVALID_MANIFEST', sanitizeDatasetString(err.message, 180));
  }

  const manifest = parseManifestEntries(id, pointer);
  let totalBytes = 0;
  const bundles = [];
  const fileDigests = [];

  for (const entry of manifest.entries) {
    const remainingBudget = spec.maxBytes - totalBytes;
    if (remainingBudget <= 0) {
      throw new DatasetError(
        'BUNDLE_TOO_LARGE',
        `Dataset '${id}' exceeds maximum total size of ${spec.maxBytes} bytes`
      );
    }
    const verified = readAndVerifyManifestFile(datasetDir, entry, remainingBudget);
    totalBytes += verified.rawBuf.length;
    fileDigests.push(verified.sha256);
    const content = parseVerifiedBundleContent(entry, verified.rawBuf);
    bundles.push({
      relPath: entry.relPath,
      sha256: verified.sha256,
      bytes: verified.rawBuf.length,
      ...content,
    });
  }

  const compositeSha256 =
    fileDigests.length === 1
      ? fileDigests[0]
      : crypto.createHash('sha256').update(fileDigests.join('\n')).digest('hex');

  return {
    datasetId: id,
    synced: true,
    source: 'offline-bundle',
    version: manifest.version,
    sha256: compositeSha256,
    bytes: totalBytes,
    syncHint: spec.syncHint,
    bundles,
  };
}

// ============================================================================
// Record Extraction & Normalization
// ============================================================================

function inferAdversarialSlices(record, sliceHint = null) {
  const matched = new Set();
  if (sliceHint && ADVERSARIAL_SLICE_SET.has(sliceHint)) {
    matched.add(sliceHint);
  }
  if (!record || typeof record !== 'object') {
    if (matched.size === 0) matched.add('blns');
    return matched;
  }

  const explicit = [record.slice, record.datasetSlice, record.collection, record.source]
    .filter((v) => typeof v === 'string')
    .map((v) => v.trim().toLowerCase());
  for (const s of explicit) {
    if (ADVERSARIAL_SLICE_SET.has(s)) matched.add(s);
  }

  if (Array.isArray(record.tags)) {
    for (const tag of record.tags) {
      if (typeof tag === 'string' && ADVERSARIAL_SLICE_SET.has(tag.trim().toLowerCase())) {
        matched.add(tag.trim().toLowerCase());
      }
    }
  }

  const id = safePrimitiveString(record.vectorId || record.id).trim().toLowerCase();
  const cat = safePrimitiveString(record.category).trim().toLowerCase();
  const cls = safePrimitiveString(record.class).trim().toLowerCase();

  if (id.startsWith('blns-') || cat === 'blns' || cls === 'naughty-string') {
    matched.add('blns');
  }
  if (
    cat === 'unicode' ||
    cls === 'trojan-source' ||
    cls === 'homoglyph' ||
    cls === 'confusable' ||
    cls === 'bidi' ||
    cls === 'zero-width' ||
    id.includes('bidi') ||
    id.includes('confusable') ||
    id.includes('unicode')
  ) {
    matched.add('unicode-confusables');
  }
  if (
    id.startsWith('seclists-') ||
    cat === 'filesystem' ||
    cat === 'path' ||
    cat === 'prompt-injection' ||
    cat === 'discovery'
  ) {
    matched.add('seclists');
  }
  if (
    id.startsWith('patt-') ||
    id.startsWith('payloads-') ||
    ['sqli', 'xss', 'ssrf', 'ssti', 'xxe', 'cmdi', 'proto', 'idor'].includes(cat)
  ) {
    matched.add('payloads-all-the-things');
  }
  if (
    record.asvsId ||
    id.startsWith('asvs-') ||
    safePrimitiveString(record.framework).toLowerCase().includes('asvs')
  ) {
    matched.add('owasp-asvs-v5');
  }
  if (
    record.cwe ||
    record.cweId ||
    id.startsWith('cwe-') ||
    cat === 'cwe-top25'
  ) {
    matched.add('mitre-cwe-top25');
  }

  if (matched.size === 0) {
    matched.add('seclists');
  }
  return matched;
}

function normalizeAdversarialItem(item, index, sliceHint = null) {
  if (typeof item === 'string') {
    const slice = sliceHint && ADVERSARIAL_SLICE_SET.has(sliceHint) ? sliceHint : 'blns';
    return {
      record: {
        id: `${slice}-${index + 1}`,
        slice,
        vector: item,
      },
      slices: new Set([slice]),
    };
  }
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    return null;
  }
  const slices = inferAdversarialSlices(item, sliceHint);
  const primarySlice = sliceHint && slices.has(sliceHint) ? sliceHint : [...slices][0];
  const record = {
    ...(item.vectorId ? { id: item.vectorId } : item.id ? { id: item.id } : { id: `${primarySlice}-${index + 1}` }),
    slice: primarySlice,
  };
  for (const key of Object.keys(item)) {
    if (FORBIDDEN_KEYS.has(key) || key === 'id' || key === 'vectorId' || key === 'slice') continue;
    record[key] = item[key];
  }
  return { record, slices };
}

function extractAdversarialRecords(loaded) {
  const out = [];
  for (const bundle of loaded.bundles) {
    if (bundle.kind === 'records') {
      bundle.records.forEach((item, idx) => {
        const norm = normalizeAdversarialItem(item, idx, bundle.sliceHint);
        if (norm) out.push(norm);
      });
      continue;
    }

    const parsed = bundle.parsed;
    if (Array.isArray(parsed)) {
      parsed.forEach((item, idx) => {
        const norm = normalizeAdversarialItem(item, idx, bundle.sliceHint);
        if (norm) out.push(norm);
      });
      continue;
    }

    if (parsed.slices && typeof parsed.slices === 'object' && !Array.isArray(parsed.slices)) {
      for (const [sliceKey, list] of Object.entries(parsed.slices)) {
        if (FORBIDDEN_KEYS.has(sliceKey) || !Array.isArray(list)) continue;
        const normSlice = sliceKey.trim().toLowerCase();
        list.forEach((item, idx) => {
          const norm = normalizeAdversarialItem(item, idx, normSlice);
          if (norm) out.push(norm);
        });
      }
    }

    for (const containerKey of ['records', 'items', 'vectors', 'entries', 'strings']) {
      if (Array.isArray(parsed[containerKey])) {
        parsed[containerKey].forEach((item, idx) => {
          const norm = normalizeAdversarialItem(item, idx, bundle.sliceHint);
          if (norm) out.push(norm);
        });
      }
    }
  }
  return out;
}

function buildBuiltinAdversarialFallback(slice = null) {
  const out = [];
  const pushCorpus = (targetSlice, catList) => {
    for (const cat of catList) {
      if (!hasOwn(CATEGORIES, cat)) continue;
      const vectors = CATEGORIES[cat];
      for (let i = 0; i < vectors.length; i++) {
        const v = vectors[i];
        out.push({
          record: {
            id: `builtin-${cat}-${i + 1}`,
            slice: targetSlice,
            category: cat,
            vector: typeof v === 'string' ? v : JSON.stringify(v),
          },
          slices: new Set([targetSlice]),
        });
      }
    }
  };

  pushCorpus('seclists', ['path', 'shell', 'prompt']);
  pushCorpus('payloads-all-the-things', ['proto', 'script', 'sql', 'idor']);

  for (const probe of BUILTIN_UNICODE_PROBES) {
    out.push({
      record: { ...probe },
      slices: new Set(['unicode-confusables', 'blns']),
    });
  }
  pushCorpus('blns', ['proto', 'script']);

  for (const asvs of BUILTIN_ASVS_STUB) {
    out.push({ record: { ...asvs }, slices: new Set(['owasp-asvs-v5']) });
  }
  for (const cwe of BUILTIN_CWE_TOP25_STUB) {
    out.push({ record: { ...cwe }, slices: new Set(['mitre-cwe-top25']) });
  }

  if (!slice || slice === 'all') return out;
  return out.filter((item) => item.slices.has(slice));
}

function extractCwesFromRecord(raw) {
  const found = new Set();
  const add = (val) => {
    if (typeof val !== 'string' && typeof val !== 'number') return;
    let s = String(val).trim().toUpperCase();
    if (/^\d{1,5}$/.test(s)) s = `CWE-${s}`;
    if (CWE_ID_RE.test(s)) found.add(s);
  };
  if (Array.isArray(raw.cwes)) raw.cwes.forEach(add);
  if (Array.isArray(raw.cweIds)) raw.cweIds.forEach(add);
  add(raw.cwe);
  add(raw.cweId);
  return [...found];
}

function normalizeProbability(val) {
  const n = safeFiniteNumber(val);
  if (n === null) return null;
  const clamped = Math.max(0, Math.min(1, n));
  return Math.round(clamped * 100000) / 100000;
}

function normalizeKevEpssRecord(raw, epssLookup = null) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rawCve = safePrimitiveString(raw.cve || raw.cveID || raw.cveId || raw.id).trim().toUpperCase();
  if (!CVE_ID_RE.test(rawCve)) return null;

  const epssExtra = epssLookup && epssLookup.has(rawCve) ? epssLookup.get(rawCve) : null;
  const cwes = extractCwesFromRecord(raw);

  let inKev = true;
  if (typeof raw.inKev === 'boolean') inKev = raw.inKev;
  else if (typeof raw.kev === 'boolean') inKev = raw.kev;
  else if (
    raw.dueDate === undefined &&
    raw.dateAdded === undefined &&
    raw.knownRansomware === undefined &&
    raw.knownRansomwareCampaignUse === undefined &&
    raw.vendor === undefined &&
    raw.vendorProject === undefined
  ) {
    inKev = false;
  }

  let knownRansomware = false;
  if (typeof raw.knownRansomware === 'boolean') {
    knownRansomware = raw.knownRansomware;
  } else if (typeof raw.knownRansomwareCampaignUse === 'string') {
    knownRansomware = raw.knownRansomwareCampaignUse.trim().toLowerCase() === 'known';
  }

  const epssScore = normalizeProbability(
    raw.epssScore ?? raw.epss ?? (epssExtra ? epssExtra.epssScore ?? epssExtra.epss : null)
  );
  const epssPercentile = normalizeProbability(
    raw.epssPercentile ??
      raw.percentile ??
      (epssExtra ? epssExtra.epssPercentile ?? epssExtra.percentile : null)
  );

  const entry = {
    cve: rawCve,
    ...(cwes.length > 0 ? { cwes } : {}),
    inKev,
    knownRansomware,
    epssScore,
    epssPercentile,
  };

  const vendor = raw.vendor || raw.vendorProject;
  if (typeof vendor === 'string' && vendor.trim()) entry.vendor = vendor.trim();
  if (typeof raw.product === 'string' && raw.product.trim()) entry.product = raw.product.trim();
  if (typeof raw.dueDate === 'string' && raw.dueDate.trim()) entry.dueDate = raw.dueDate.trim();
  const summary = raw.summary || raw.shortDescription || raw.vulnerabilityName;
  if (typeof summary === 'string' && summary.trim()) entry.summary = summary.trim();

  return entry;
}

function extractKevEpssRecords(loaded) {
  const epssLookup = new Map();
  const byCve = new Map();

  for (const bundle of loaded.bundles) {
    if (bundle.kind === 'json' && bundle.parsed && typeof bundle.parsed === 'object' && !Array.isArray(bundle.parsed)) {
      const epssObj = bundle.parsed.epss;
      if (epssObj && typeof epssObj === 'object' && !Array.isArray(epssObj)) {
        for (const [k, v] of Object.entries(epssObj)) {
          if (FORBIDDEN_KEYS.has(k) || !v || typeof v !== 'object') continue;
          const cve = k.trim().toUpperCase();
          if (CVE_ID_RE.test(cve)) epssLookup.set(cve, v);
        }
      }
    }
  }

  const ingestItem = (item) => {
    const norm = normalizeKevEpssRecord(item, epssLookup);
    if (!norm) return;
    const prev = byCve.get(norm.cve);
    if (!prev) {
      byCve.set(norm.cve, norm);
      return;
    }
    const mergedCwes = [...new Set([...(prev.cwes || []), ...(norm.cwes || [])])];
    byCve.set(norm.cve, {
      ...prev,
      ...norm,
      ...(mergedCwes.length > 0 ? { cwes: mergedCwes } : {}),
      inKev: prev.inKev || norm.inKev,
      knownRansomware: prev.knownRansomware || norm.knownRansomware,
      epssScore: norm.epssScore !== null ? norm.epssScore : prev.epssScore,
      epssPercentile: norm.epssPercentile !== null ? norm.epssPercentile : prev.epssPercentile,
    });
  };

  for (const bundle of loaded.bundles) {
    if (bundle.kind === 'records') {
      bundle.records.forEach(ingestItem);
      continue;
    }
    const parsed = bundle.parsed;
    if (Array.isArray(parsed)) {
      parsed.forEach(ingestItem);
      continue;
    }
    for (const key of ['records', 'vulnerabilities', 'items', 'entries']) {
      if (Array.isArray(parsed[key])) {
        parsed[key].forEach(ingestItem);
      }
    }
    if (parsed.cves && typeof parsed.cves === 'object' && !Array.isArray(parsed.cves)) {
      for (const [cveKey, val] of Object.entries(parsed.cves)) {
        if (FORBIDDEN_KEYS.has(cveKey) || !val || typeof val !== 'object') continue;
        ingestItem({ cve: cveKey, ...val });
      }
    }
  }

  // Also include EPSS-only entries not listed in KEV so CVE lookups return accurate inKev: false + EPSS.
  for (const [cve, val] of epssLookup.entries()) {
    if (!byCve.has(cve)) {
      ingestItem({ cve, inKev: false, ...val });
    }
  }

  const list = [...byCve.values()];
  list.sort((a, b) => {
    if (a.inKev !== b.inKev) return a.inKev ? -1 : 1;
    if (a.knownRansomware !== b.knownRansomware) return a.knownRansomware ? -1 : 1;
    const scoreDiff = (b.epssScore ?? -1) - (a.epssScore ?? -1);
    if (scoreDiff !== 0) return scoreDiff;
    return a.cve.localeCompare(b.cve);
  });
  return list;
}

function recordMatchesSearchTokens(record, tokens) {
  if (!tokens || tokens.length === 0) return true;
  const hay = JSON.stringify(record).toLowerCase();
  return tokens.every((tok) => hay.includes(tok));
}

// ============================================================================
// Bounded Serialization, Optional --out Dump, and Public Query API
// ============================================================================

function formatSafeExportPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath).split(path.sep).join('/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && !hasAnySensitivePathLeak(rel)) {
    return rel;
  }
  const base = path.basename(absPath).replace(/[^A-Za-z0-9._-]/g, '_') || 'dataset-query.json';
  return hasAnySensitivePathLeak(base) ? 'redacted.json' : base;
}

function writeOptionalQueryOut(outPathRaw, cwd, payload) {
  if (typeof outPathRaw !== 'string' || !outPathRaw.trim()) {
    throw new DatasetError('INVALID_PATH', '--out path must be a non-empty string');
  }
  if (outPathRaw.includes('\0') || isUncPath(outPathRaw)) {
    throw new DatasetError('INVALID_PATH', '--out path must not contain NUL bytes or UNC prefix');
  }
  const baseCwd = path.resolve(cwd || process.cwd());
  const absOut = path.isAbsolute(outPathRaw)
    ? path.resolve(outPathRaw)
    : path.resolve(baseCwd, outPathRaw);
  try {
    assertNotProtectedOutputPath(absOut, 'dataset query export');
  } catch (err) {
    throw new DatasetError('PATH_TRAVERSAL', sanitizeDatasetString(err && err.message ? err.message : String(err), 180));
  }
  const serialized = JSON.stringify(payload, null, 2) + '\n';
  if (
    findSensitiveViolation(serialized, payload) ||
    findSecret(serialized, 'full') ||
    findSourceDlpViolation(serialized) ||
    hasSensitiveStringLeaf(payload)
  ) {
    throw new DatasetError('OUTPUT_OPSEC_VIOLATION', 'Refusing to write dataset export containing sensitive material');
  }
  try {
    writeAtomicNoFollow(absOut, serialized, 'dataset query export', 0o600);
  } catch (err) {
    throw wrapFsSafetyError(err, 'INVALID_PATH');
  }
  return formatSafeExportPath(absOut, baseCwd);
}

function finalizeOutputBytes(result) {
  for (let i = 0; i < 4; i++) {
    const json = JSON.stringify(result);
    const bytes = Buffer.byteLength(json, 'utf8');
    if (result.outputBytes === bytes) return { json, bytes };
    result.outputBytes = bytes;
  }
  const json = JSON.stringify(result);
  const bytes = Buffer.byteLength(json, 'utf8');
  result.outputBytes = bytes;
  return { json, bytes };
}

function trimRecordsBinarySearch(result, budget) {
  const full = result.records;
  const applyLen = (len) => {
    result.records = full.slice(0, len);
    result.returned = result.records.length;
    result.hasMore = result.offset + result.returned < result.totalMatches;
    result.nextOffset = result.hasMore ? result.offset + result.returned : null;
    if (len < full.length || result.hasMore) result.truncated = true;
    return finalizeOutputBytes(result);
  };
  let cur = finalizeOutputBytes(result);
  if (cur.bytes <= budget || full.length === 0) return cur;
  result.truncated = true;
  let lo = 0;
  let hi = full.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (applyLen(mid).bytes <= budget) lo = mid;
    else hi = mid - 1;
  }
  cur = applyLen(lo);
  if (cur.bytes > budget && lo > 0) {
    cur = applyLen(0);
  }
  return cur;
}

function enforceQueryByteBudget(result, maxBytes) {
  // Reserve 1 byte so callers appending '\n' on stdout still fit strictly within <= maxBytes.
  const budget = Math.max(256, Math.min(MAX_DATASET_QUERY_BYTES, maxBytes)) - 1;
  let { json, bytes } = trimRecordsBinarySearch(result, budget);

  if (bytes > budget) {
    result.truncated = true;
    if (typeof result.query === 'string' && result.query.length > 32) {
      result.query = truncateUtf8(result.query, 32).text;
    }
    if (typeof result.outPath === 'string' && result.outPath.length > 48) {
      result.outPath = truncateUtf8(result.outPath, 48).text;
    }
    if (typeof result.syncHint === 'string' && result.syncHint.length > 48) {
      result.syncHint = truncateUtf8(result.syncHint, 48).text;
    }
    ({ json, bytes } = finalizeOutputBytes(result));
  }

  // Final defense-in-depth OPSEC sweep across the exact serialized JSON payload and raw string leaves.
  if (
    findSensitiveViolation(json, result) ||
    findSecret(json, 'full') ||
    findSourceDlpViolation(json) ||
    hasSensitiveStringLeaf(result.records) ||
    (result.query && hasAnySensitivePathLeak(result.query)) ||
    (result.outPath && hasAnySensitivePathLeak(result.outPath))
  ) {
    result.records = result.records.map((rec) => {
      const recStr = JSON.stringify(rec);
      return findSensitiveViolation(recStr, rec) ||
        findSecret(recStr, 'full') ||
        findSourceDlpViolation(recStr) ||
        hasSensitiveStringLeaf(rec)
        ? { redacted: true }
        : rec;
    });
    if (result.query && hasAnySensitivePathLeak(result.query)) {
      result.query = '[redacted]';
    }
    if (result.outPath && hasAnySensitivePathLeak(result.outPath)) {
      result.outPath = 'redacted.json';
    }
    ({ json, bytes } = trimRecordsBinarySearch(result, budget));
  }

  if (bytes > budget) {
    throw new DatasetError(
      'OUTPUT_BUDGET_EXCEEDED',
      `Dataset query output (${bytes} bytes) exceeds budget (${budget} bytes)`
    );
  }
  return result;
}

function enforceQueryOpsecOnly(result) {
  const json = JSON.stringify(result);
  if (
    findSensitiveViolation(json, result) ||
    findSecret(json, 'full') ||
    findSourceDlpViolation(json) ||
    hasSensitiveStringLeaf(result.records) ||
    (result.query && hasAnySensitivePathLeak(result.query)) ||
    (result.outPath && hasAnySensitivePathLeak(result.outPath))
  ) {
    result.records = result.records.map((rec) => {
      const recStr = JSON.stringify(rec);
      return findSensitiveViolation(recStr, rec) ||
        findSecret(recStr, 'full') ||
        findSourceDlpViolation(recStr) ||
        hasSensitiveStringLeaf(rec)
        ? { redacted: true }
        : rec;
    });
    if (result.query && hasAnySensitivePathLeak(result.query)) {
      result.query = '[redacted]';
    }
    if (result.outPath && hasAnySensitivePathLeak(result.outPath)) {
      result.outPath = 'redacted.json';
    }
  }
  return result;
}

/**
 * Queries a locally synced, SHA-256-verified Crew offline dataset (or graceful built-in fallback
 * when not yet synced), enforcing MAX_DATASET_QUERY_BYTES = 8192 UTF-8 byte cap with deterministic
 * limit/offset pagination and optional --out file dump.
 */
function queryDataset(datasetId, opts = {}) {
  const id = validateDatasetId(datasetId);
  const spec = DATASET_CATALOG[id];
  const options = opts && typeof opts === 'object' ? opts : {};
  let outputFormat = 'json';
  try {
    outputFormat = parseOutputFormatFlag(options.format, 'json');
  } catch (err) {
    throw new DatasetError('INVALID_OUTPUT_FORMAT', err && err.message ? err.message : String(err));
  }

  if (options.query !== undefined && options.query !== null) {
    const qStr = String(options.query);
    if (qStr.includes('\0')) {
      throw new DatasetError('INVALID_QUERY', 'Query string must not contain NUL bytes');
    }
    if (Buffer.byteLength(qStr, 'utf8') > MAX_QUERY_STRING_BYTES) {
      throw new DatasetError(
        'INVALID_QUERY',
        `Query string exceeds ${MAX_QUERY_STRING_BYTES}-byte limit`
      );
    }
  }

  let normalizedSlice = null;
  if (options.slice !== undefined && options.slice !== null && String(options.slice).trim() !== '') {
    const s = String(options.slice).trim().toLowerCase();
    if (s.includes('\0') || s.includes('..') || /[\\/]/.test(s)) {
      throw new DatasetError('INVALID_SLICE', 'Rejected unsafe slice name');
    }
    if (id === 'adversarial-seclists-blns') {
      if (s !== 'all' && !ADVERSARIAL_SLICE_SET.has(s)) {
        throw new DatasetError(
          'INVALID_SLICE',
          `Unsupported slice '${s}' for '${id}' (allowed: ${ADVERSARIAL_SLICES.join(', ')})`
        );
      }
      normalizedSlice = s;
    } else if (id === 'cisa-kev-epss') {
      if (s !== 'all' && !spec.slices.includes(s)) {
        throw new DatasetError(
          'INVALID_SLICE',
          `Unsupported slice '${s}' for '${id}' (allowed: ${spec.slices.join(', ')})`
        );
      }
      normalizedSlice = s;
    }
  }

  const cveFilter = normalizeCveId(options.cve);
  const cweFilter = normalizeCweId(options.cwe);

  const rawLimit = options.limit === undefined ? DEFAULT_QUERY_LIMIT : Number(options.limit);
  const limit = Number.isFinite(rawLimit)
    ? Math.max(1, Math.min(MAX_QUERY_LIMIT, Math.floor(rawLimit)))
    : DEFAULT_QUERY_LIMIT;

  const rawOffset = options.offset === undefined ? 0 : Number(options.offset);
  const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0;

  const rawMaxBytes =
    options.maxBytes === undefined ? MAX_DATASET_QUERY_BYTES : Number(options.maxBytes);
  const maxBytes = Number.isFinite(rawMaxBytes)
    ? Math.max(256, Math.min(MAX_DATASET_QUERY_BYTES, Math.floor(rawMaxBytes)))
    : MAX_DATASET_QUERY_BYTES;

  const queryText =
    options.query !== undefined && options.query !== null && String(options.query).trim()
      ? String(options.query).trim()
      : null;
  const searchTokens = queryText
    ? queryText.toLowerCase().split(/\s+/).filter(Boolean)
    : [];

  const loaded = loadVerifiedDataset(id, options);
  let matched = [];

  if (id === 'adversarial-seclists-blns') {
    const rawItems = loaded.synced
      ? extractAdversarialRecords(loaded)
      : buildBuiltinAdversarialFallback(normalizedSlice);

    for (const item of rawItems) {
      if (normalizedSlice && normalizedSlice !== 'all' && !item.slices.has(normalizedSlice)) {
        continue;
      }
      if (cweFilter) {
        const itemCwes = extractCwesFromRecord(item.record);
        if (!itemCwes.includes(cweFilter)) continue;
      }
      if (cveFilter) {
        const recCve = safePrimitiveString(item.record.cve).trim().toUpperCase();
        if (recCve !== cveFilter) continue;
      }
      if (!recordMatchesSearchTokens(item.record, searchTokens)) continue;
      matched.push(item.record);
    }
  } else if (id === 'cisa-kev-epss') {
    const rawItems = loaded.synced ? extractKevEpssRecords(loaded) : [];
    for (const rec of rawItems) {
      if (normalizedSlice === 'kev' && !rec.inKev) continue;
      if (normalizedSlice === 'epss' && rec.epssScore === null) continue;
      if (cveFilter && rec.cve !== cveFilter) continue;
      if (cweFilter && !(Array.isArray(rec.cwes) && rec.cwes.includes(cweFilter))) continue;
      if (!recordMatchesSearchTokens(rec, searchTokens)) continue;
      matched.push(rec);
    }
  }

  const totalMatches = matched.length;
  const pageSlice = matched.slice(offset, offset + limit);

  let safeOutPath = null;
  const requestedOut = options.outPath !== undefined ? options.outPath : options.out;
  if (requestedOut !== undefined && requestedOut !== null && requestedOut !== '') {
    const sanitizedAll = matched.map((r) => sanitizeRecordValue(r, 0));
    safeOutPath = writeOptionalQueryOut(requestedOut, options.cwd, {
      datasetId: id,
      source: loaded.source,
      synced: loaded.synced,
      version: loaded.version || 'builtin-fallback',
      sha256: loaded.sha256,
      slice: normalizedSlice,
      cve: cveFilter,
      cwe: cweFilter,
      query: queryText ? sanitizeDatasetString(queryText, 128) : null,
      totalMatches,
      records: sanitizedAll,
    });
  }

  const result = {
    datasetId: id,
    source: loaded.source,
    synced: loaded.synced,
    version: loaded.version || 'builtin-fallback',
    sha256: loaded.sha256,
    syncHint: spec.syncHint,
    slice: normalizedSlice,
    ...(cveFilter ? { cve: cveFilter } : {}),
    ...(cweFilter ? { cwe: cweFilter } : {}),
    ...(queryText ? { query: sanitizeDatasetString(queryText, 128) } : {}),
    offset,
    limit,
    totalMatches,
    returned: 0,
    hasMore: false,
    nextOffset: null,
    truncated: false,
    ...(outputFormat === 'json' ? { outputBytes: 0 } : {}),
    ...(safeOutPath ? { outPath: safeOutPath } : {}),
    records: [],
  };

  result.records = pageSlice.map((rawRec) => sanitizeRecordValue(rawRec, 0));
  result.returned = result.records.length;
  result.hasMore = result.offset + result.returned < result.totalMatches;
  result.nextOffset = result.hasMore ? result.offset + result.returned : null;
  if (result.hasMore) result.truncated = true;

  if (outputFormat === 'toon') {
    return enforceQueryOpsecOnly(result);
  }

  return enforceQueryByteBudget(result, maxBytes);
}

/**
 * Verifies a single dataset's symlink safety, manifest validity, and SHA-256 checksums.
 * Symlink/traversal violations throw fail-closed; unsynced datasets return `{ synced: false, valid: null }`.
 */
function verifyDataset(datasetId, opts = {}) {
  const id = validateDatasetId(datasetId);
  const spec = DATASET_CATALOG[id];
  const loaded = loadVerifiedDataset(id, opts);

  return {
    id,
    synced: loaded.synced,
    valid: loaded.synced ? true : null,
    source: loaded.source,
    version: loaded.version,
    sha256: loaded.sha256,
    bytes: loaded.synced ? loaded.bytes : null,
    slices: [...spec.slices],
    syncHint: spec.syncHint,
  };
}

/**
 * Returns compact, OPSEC-safe installation & verification status for supported offline datasets.
 * Fails closed on symlinked datasets root or ancestor symlinks.
 */
function getDatasetStatus(opts = {}) {
  const options = opts && typeof opts === 'object' ? opts : {};
  const env = options.env || process.env;
  // Validate root containment upfront (fail-closed on symlinked datasets/ root).
  resolveDatasetsRoot(env, options);

  const ids = options.datasetId
    ? [validateDatasetId(options.datasetId)]
    : SUPPORTED_DATASET_IDS;

  const datasets = [];
  for (const id of ids) {
    const spec = DATASET_CATALOG[id];
    try {
      datasets.push(verifyDataset(id, options));
    } catch (err) {
      if (err instanceof DatasetError && (err.code === 'SYMLINK_REJECTED' || err.code === 'PATH_TRAVERSAL')) {
        throw err;
      }
      datasets.push({
        id,
        synced: true,
        valid: false,
        source: 'offline-bundle',
        version: null,
        sha256: null,
        bytes: null,
        slices: [...spec.slices],
        syncHint: spec.syncHint,
        error: sanitizeDatasetString(err && err.message ? err.message : String(err), 160),
      });
    }
  }

  return {
    storeLocation: '$CREW_CONFIG_DIR/datasets',
    offlineOnly: true,
    datasets,
  };
}

/**
 * Convenience lookup into `cisa-kev-epss` by CVE ID and/or CWE ID.
 */
function lookupKevEpss(criteria = {}, opts = {}) {
  const c = criteria && typeof criteria === 'object' ? criteria : {};
  return queryDataset('cisa-kev-epss', {
    ...opts,
    cve: c.cve,
    cwe: c.cwe,
    query: c.query,
    limit: c.limit ?? opts.limit,
    offset: c.offset ?? opts.offset,
  });
}

/**
 * Loads an in-memory lookup index over `cisa-kev-epss` (single SHA-256 verification pass)
 * for high-throughput SARIF prioritization in engine/sarif-bridge.js.
 */
function loadKevEpssIndex(opts = {}) {
  const loaded = loadVerifiedDataset('cisa-kev-epss', opts);
  const byCve = new Map();
  const byCwe = new Map();

  if (loaded.synced) {
    for (const rec of extractKevEpssRecords(loaded)) {
      byCve.set(rec.cve, rec);
      if (Array.isArray(rec.cwes)) {
        for (const cwe of rec.cwes) {
          if (!byCwe.has(cwe)) byCwe.set(cwe, []);
          byCwe.get(cwe).push(rec);
        }
      }
    }
  }

  return {
    datasetId: 'cisa-kev-epss',
    synced: loaded.synced,
    source: loaded.source,
    version: loaded.version || 'builtin-fallback',
    sha256: loaded.sha256,
    syncHint: loaded.syncHint,
    byCve,
    byCwe,
  };
}

/**
 * Loads an in-memory reference index for `mitre-cwe-top25` and `owasp-asvs-v5` slices
 * (falls back cleanly to compact built-in CWE/ASVS stubs when unsynced).
 */
function loadAdversarialReferenceIndex(opts = {}) {
  const loaded = loadVerifiedDataset('adversarial-seclists-blns', opts);
  const rawItems = loaded.synced
    ? extractAdversarialRecords(loaded)
    : buildBuiltinAdversarialFallback('all');

  const cweTop25 = new Map();
  const asvsById = new Map();

  for (const item of rawItems) {
    if (item.slices.has('mitre-cwe-top25')) {
      const cwes = extractCwesFromRecord(item.record);
      for (const cwe of cwes) {
        if (!cweTop25.has(cwe)) {
          const parsedRank = safeFiniteNumber(item.record.rank);
          const rank = parsedRank !== null ? parsedRank : 25;
          cweTop25.set(cwe, {
            cwe,
            rank,
            title: sanitizeDatasetString(
              safePrimitiveString(item.record.title) || safePrimitiveString(item.record.description) || cwe,
              120
            ),
          });
        }
      }
    }
    if (item.slices.has('owasp-asvs-v5')) {
      const asvsId = safePrimitiveString(item.record.asvsId || item.record.id)
        .trim()
        .toUpperCase()
        .replace(/^ASVS[-_\s:]*/i, '');
      if (asvsId && !asvsById.has(asvsId)) {
        const parsedLevel = safeFiniteNumber(item.record.level);
        asvsById.set(asvsId, {
          asvsId,
          level: parsedLevel !== null ? parsedLevel : 1,
          title: sanitizeDatasetString(
            safePrimitiveString(item.record.title) || safePrimitiveString(item.record.description) || asvsId,
            120
          ),
        });
      }
    }
  }

  return {
    datasetId: 'adversarial-seclists-blns',
    synced: loaded.synced,
    source: loaded.source,
    version: loaded.version || 'builtin-fallback',
    sha256: loaded.sha256,
    syncHint: loaded.syncHint,
    cweTop25,
    asvsById,
  };
}

function synthesizeConfusableVector(rawCodepoints) {
  if (typeof rawCodepoints !== 'string' || !rawCodepoints.trim()) return null;
  const tokens = rawCodepoints.trim().split(/\s+/).slice(0, 16);
  const codePoints = [];
  for (const tok of tokens) {
    if (!/^[0-9A-Fa-f]{2,6}$/.test(tok)) return null;
    const cp = Number.parseInt(tok, 16);
    if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return null;
    }
    codePoints.push(cp);
  }
  if (codePoints.length === 0) return null;
  try {
    return String.fromCodePoint(...codePoints);
  } catch {
    return null;
  }
}

/**
 * Extracts bounded fuzz vector strings from an `adversarial-seclists-blns` slice
 * (with automatic built-in fallback when unsynced) for engine/chaos-runner.js runPayloadFuzz.
 */
function getFuzzVectorsForSlice(slice = 'all', opts = {}) {
  const options = opts && typeof opts === 'object' ? opts : {};
  const normSlice = String(slice || 'all').trim().toLowerCase();
  if (normSlice !== 'all' && !ADVERSARIAL_SLICE_SET.has(normSlice)) {
    throw new DatasetError(
      'INVALID_SLICE',
      `Unsupported datasetSlice '${normSlice}' (allowed: all, ${ADVERSARIAL_SLICES.join(', ')})`
    );
  }
  const rawLimit = options.limit === undefined ? 64 : Number(options.limit);
  const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(256, Math.floor(rawLimit))) : 64;

  const loaded = loadVerifiedDataset('adversarial-seclists-blns', options);
  const rawItems = loaded.synced
    ? extractAdversarialRecords(loaded)
    : buildBuiltinAdversarialFallback(normSlice);

  const vectors = [];
  const seen = new Set();
  for (const item of rawItems) {
    if (normSlice !== 'all' && !item.slices.has(normSlice)) continue;
    const candidate =
      typeof item.record.vector === 'string'
        ? item.record.vector
        : typeof item.record.payload === 'string'
          ? item.record.payload
          : typeof item.record.probe === 'string'
            ? item.record.probe
            : typeof item.record.sourceCodepoints === 'string'
              ? synthesizeConfusableVector(item.record.sourceCodepoints)
              : typeof item.record.description === 'string'
                ? item.record.description
                : null;
    if (!candidate || seen.has(candidate)) continue;
    seen.add(candidate);
    vectors.push(candidate);
    if (vectors.length >= limit) break;
  }

  return {
    datasetId: 'adversarial-seclists-blns',
    slice: normSlice,
    source: loaded.source,
    synced: loaded.synced,
    version: loaded.version || 'builtin-fallback',
    sha256: loaded.sha256,
    syncHint: loaded.syncHint,
    vectors,
  };
}

module.exports = {
  MAX_DATASET_QUERY_BYTES,
  MAX_POINTER_BYTES,
  DEFAULT_QUERY_LIMIT,
  MAX_QUERY_LIMIT,
  DATASET_CURRENT_POINTER_FILENAME,
  DATASET_BUNDLE_FILENAME,
  DATASET_CATALOG,
  SUPPORTED_DATASET_IDS,
  ADVERSARIAL_SLICES,
  BUILTIN_UNICODE_PROBES,
  DatasetError,
  validateDatasetId,
  validateDatasetVersion,
  validateRelativeBundlePath,
  validateSha256Hex,
  verifySha256ConstantTime,
  normalizeCveId,
  normalizeCweId,
  resolveDatasetsRoot,
  loadVerifiedDataset,
  verifyDataset,
  getDatasetStatus,
  queryDataset,
  lookupKevEpss,
  loadKevEpssIndex,
  loadAdversarialReferenceIndex,
  getFuzzVectorsForSlice,
};
