'use strict';
// Deterministic static Gate 2 / Source DLP / Secret / Unsafe-Code / DOM-XSS diff auditor.
// Pure Node >= 18 stdlib; zero external npm dependencies; zero outbound network I/O (--enclave safe).
// Reuses hooks/guard.js (findSourceDlpViolation, findSecret, findDynamicInnerHtml,
// findHappyPathMockCheat, findUnsafeCode, isLuhnValid), lib/fs-safe.js (readRegularFileBounded,
// assertNoAncestorSymlinks, writeAtomicNoFollow), and hooks/campaign.js (sanitizeText,
// stripInvisibleChars, findSensitiveViolation).

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotProtectedOutputPath,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  isLuhnValid,
  hasPathDlpViolation,
  findSourceDlpViolation,
  findSecret,
  findDynamicInnerHtml,
  findHappyPathMockCheat,
  findUnsafeCode,
} = require('../hooks/guard');
const {
  stripInvisibleChars,
  sanitizeText,
  findSensitiveViolation,
} = require('../hooks/campaign');
const {
  ToonFormatError,
  capToonPayload,
  parseOutputFormatFlag,
  resolveOutputFormat,
} = require('./toon-format');

const MAX_FILE_BYTES = 1024 * 1024; // 1 MiB per scanned file
const MAX_TOTAL_AUDIT_BYTES = 16 * 1024 * 1024; // 16 MiB total bytes read per auditDiff run
const DEFAULT_AUDIT_DEADLINE_MS = 30000;
const MAX_AUDIT_LINE_LENGTH = 16384;
const MAX_AUDIT_SUMMARY_BYTES = 8192; // 8 KiB hard UTF-8 cap (including trailing LF)
const MAX_TARGET_FILES = 1000;
const MAX_FINDINGS_PER_DETECTOR_PER_FILE = 64;
const MAX_FINDINGS_PER_FILE = 128;
const MAX_SNIPPET_BYTES = 140;
const BINARY_SAMPLE_CHARS = 8192;
const GIT_TIMEOUT_MS = 15000;
const GIT_MAX_BUFFER_BYTES = 4 * 1024 * 1024;

const LOCKFILE_BASENAMES = Object.freeze(
  new Set([
    'package-lock.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'cargo.lock',
    'poetry.lock',
    'composer.lock',
    'gemfile.lock',
    'go.sum',
    'pipfile.lock',
    'uv.lock',
    'bun.lock',
    'bun.lockb',
  ])
);

const SAFE_GIT_REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/~^:-]{0,127}$/;

// Scrubs Crew wire tags and untrusted prompt frames from untrusted source snippets.
const WIRE_TAG_RE =
  /\[(?:CREW|EDGELORD|RAINMAKER|NECKBEARD|PROPELLERHEAD|HIPSTER|REDLINE|INFRASMITH|TINFOIL|HEADHONCHO|PACEMAKER|DEALMAKER|CLOUTCHASER|STORYTELLER|MEASUREUP|USERCHAMP)-[A-Z0-9_-]{1,64}(?:[^A-Z0-9_\]-][^\]]{0,512})?\]|<\/?untrusted_[a-z0-9_-]{1,64}(?:[^a-z0-9_>-][^>]{0,512})?>/gi;

// Redaction patterns aligned with hooks/guard.js so raw matched PAN/SSN/secret values never appear in output.
const REDACT_SSN_RE =
  /(?<![0-9A-Za-z_.-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9A-Za-z_.-])/g;
const REDACT_PAN_CANDIDATE_RE =
  /(?<![0-9A-Za-z_])([2-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?|3\d{3}[ -]?\d{6}[ -]?\d{4,5})(?![0-9A-Za-z_])/g;
const REDACT_PRIVATE_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g;
const REDACT_PRIVATE_KEY_SINGLE_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/;
const NAMED_SECRET_SINGLE_BY_KIND = Object.freeze({
  'AWS access key': /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/,
  'GitHub token': /\b(?:gh[pousr]_[A-Za-z0-9]{20,256}|github_pat_[A-Za-z0-9_]{20,256})\b/,
  'Slack token': /\bxox[abprs]-[A-Za-z0-9-]{10,256}/,
  'Stripe live key': /\b(?:sk|rk)_live_[A-Za-z0-9]{20,256}/,
  'Google API key': /\bAIza[0-9A-Za-z_-]{35}\b/,
  'Anthropic API key': /\bsk-ant-[A-Za-z0-9_-]{20,256}/,
  'OpenAI API key': /(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]{1,64})/,
  'npm token': /\bnpm_[A-Za-z0-9]{20,256}\b/,
});
const REDACT_NAMED_SECRET_SRC =
  '(?:' +
    '\\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\\b' +
    '|\\b(?:gh[pousr]_[A-Za-z0-9]{20,256}|github_pat_[A-Za-z0-9_]{20,256})\\b' +
    '|\\bxox[abprs]-[A-Za-z0-9-]{10,256}' +
    '|\\b(?:sk|rk)_live_[A-Za-z0-9]{20,256}' +
    '|\\bAIza[0-9A-Za-z_-]{35}\\b' +
    '|\\bsk-ant-[A-Za-z0-9_-]{20,256}' +
    '|(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]{1,64})' +
    '|\\bnpm_[A-Za-z0-9]{20,256}\\b' +
  ')';
const REDACT_NAMED_SECRET_RE = new RegExp(REDACT_NAMED_SECRET_SRC, 'g');
const REDACT_NAMED_SECRET_SINGLE_RE = new RegExp(REDACT_NAMED_SECRET_SRC);
const REDACT_GENERIC_SECRET_RE =
  /(\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*)(["'`])([^"'`\s]{12,})(["'`])/gi;
const PLACEHOLDER_SECRET_RE =
  /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^>]+>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted|hostile|payload)/i;
const REDACT_AUTH_HEADER_RE =
  /(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi;

const BINARY_EXTENSIONS = Object.freeze(
  new Set([
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.icns', '.tiff', '.tif', '.avif',
    '.pdf', '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar',
    '.wasm', '.exe', '.dll', '.so', '.dylib', '.bin', '.o', '.a', '.obj', '.lib',
    '.class', '.jar', '.war', '.ear', '.pyc', '.pyo', '.pyd',
    '.ttf', '.otf', '.woff', '.woff2', '.eot',
    '.mp3', '.mp4', '.m4a', '.m4v', '.mov', '.avi', '.mkv', '.wav', '.flac', '.ogg', '.webm',
    '.sqlite', '.sqlite3', '.db', '.mdb', '.parquet', '.arrow',
  ])
);

const SCRUBBED_GIT_ENV_KEYS = Object.freeze(
  new Set([
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'LD_AUDIT',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
    'GIT_EXTERNAL_DIFF',
    'GIT_PAGER',
    'GIT_EDITOR',
    'GIT_CONFIG_PARAMETERS',
    'GIT_CONFIG_COUNT',
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'GIT_COMMON_DIR',
    'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    'GIT_OBJECT_DIRECTORY',
    'GIT_TEMPLATE_DIR',
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'ALL_PROXY',
    'NO_PROXY',
    'PYTHONPATH',
    'PYTHONSTARTUP',
    'RUSTC_WRAPPER',
    'RUSTC_WORKSPACE_WRAPPER',
  ])
);

const CATEGORY_ORDER = Object.freeze([
  'source-dlp',
  'secret',
  'unsafe-code',
  'dom-xss',
  'gate2-mock-cheat',
]);

const SECRET_KIND_TO_RULE = Object.freeze({
  'private key': 'private-key',
  'AWS access key': 'aws-access-key',
  'GitHub token': 'github-token',
  'Slack token': 'slack-token',
  'Stripe live key': 'stripe-live-key',
  'Google API key': 'google-api-key',
  'Anthropic API key': 'anthropic-api-key',
  'OpenAI API key': 'openai-api-key',
  'npm token': 'npm-token',
  'credential assigned a literal value': 'generic-secret',
});

class StaticGateAuditError extends Error {
  constructor(code, message, details = null, exitCode = 2) {
    super(message);
    this.name = 'StaticGateAuditError';
    this.code = code;
    this.details = details;
    this.exitCode = exitCode;
  }
}

function isUncPath(rawPath) {
  const s = String(rawPath || '');
  return /^\\\\[^\\]/.test(s) || /^\/\/[^/]/.test(s);
}

function hasParentTraversalSegment(rawPath) {
  const parts = String(rawPath || '').split(/[\\/]+/);
  return parts.includes('..');
}

function hasControlChars(raw) {
  return /[\u0000-\u001F\u007F]/.test(String(raw || ''));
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

function slugifyRule(raw, fallback = 'static-gate-violation') {
  const s = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+/, '')
    .replace(/(?<!-)-+$/, '')
    .slice(0, 48);
  return s || fallback;
}

function normalizeSecretRule(kind) {
  if (typeof kind === 'string' && Object.prototype.hasOwnProperty.call(SECRET_KIND_TO_RULE, kind)) {
    return SECRET_KIND_TO_RULE[kind];
  }
  return slugifyRule(kind, 'secret-literal');
}

function normalizeUnsafeRule(kind) {
  if (/tls verification/i.test(String(kind || ''))) {
    return 'tls-verification-disabled';
  }
  return slugifyRule(kind, 'unsafe-code');
}

function hasAnySensitiveLeak(text, obj = null) {
  const s = String(text || '');
  return Boolean(
    findSensitiveViolation(s, obj || undefined) ||
      findSecret(s, 'full') ||
      findSourceDlpViolation(s)
  );
}

function hasPathSensitiveLeak(p) {
  const s = String(p || '');
  return Boolean(hasAnySensitiveLeak(s) || hasPathDlpViolation(s));
}

function sanitizeErrorMessage(raw, maxLen = 180) {
  let s = stripInvisibleChars(String(raw == null ? '' : raw)).replace(/[\u2028\u2029]/g, ' ');
  s = redactDlpAndSecrets(s);
  s = s.replace(/[\u0000-\u001F\u007F]+/g, ' ').replace(WIRE_TAG_RE, '[wire-tag-redacted]');
  s = redactDlpAndSecrets(s);
  s = sanitizeText(s, maxLen * 2);
  s = stripInvisibleChars(s).replace(/[\u2028\u2029]/g, ' ').replace(WIRE_TAG_RE, '[wire-tag-redacted]');
  WIRE_TAG_RE.lastIndex = 0;
  if (hasPathSensitiveLeak(s) || WIRE_TAG_RE.test(s)) {
    WIRE_TAG_RE.lastIndex = 0;
    return 'Static gate audit error (details redacted)';
  }
  WIRE_TAG_RE.lastIndex = 0;
  return truncateUtf8(s.replace(/\s{2,}/g, ' ').trim(), maxLen).text;
}

function wrapFsError(err, fallbackCode = 'INVALID_PATH') {
  if (err instanceof StaticGateAuditError) return err;
  const msg = String((err && err.message) || err || 'Filesystem safety violation');
  if (/symlink/i.test(msg) || (err && err.code === 'ELOOP')) {
    return new StaticGateAuditError('SYMLINK_REJECTED', sanitizeErrorMessage(msg), null, 2);
  }
  if (err && err.code === 'ENOENT') {
    return new StaticGateAuditError('FILE_NOT_FOUND', sanitizeErrorMessage(msg), null, 2);
  }
  return new StaticGateAuditError(fallbackCode, sanitizeErrorMessage(msg), null, 2);
}

function isKnownCardIinLocal(digits) {
  const len = digits.length;
  if (/^4/.test(digits) && (len === 13 || len === 16 || len === 19)) return true;
  if (/^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digits) && len === 16) return true;
  if (/^3[47]/.test(digits) && len === 15) return true;
  if (/^(?:6011|65|64[4-9])/.test(digits) && len === 16) return true;
  if (/^35(?:2[89]|[3-8]\d)/.test(digits) && len === 16) return true;
  if (/^(?:30[0-5]|36|38)/.test(digits) && (len === 14 || len === 16)) return true;
  return false;
}

function redactDlpAndSecrets(raw) {
  let s = String(raw == null ? '' : raw);
  s = s.replace(REDACT_SSN_RE, '[REDACTED-SSN]');
  s = s.replace(REDACT_PAN_CANDIDATE_RE, (match, candidate) => {
    const digits = String(candidate || '').replace(/[ -]/g, '');
    if (isKnownCardIinLocal(digits) && isLuhnValid(digits)) {
      return '[REDACTED-PAN]';
    }
    return match;
  });
  s = s.replace(REDACT_PRIVATE_KEY_RE, '[REDACTED-PRIVATE-KEY]');
  s = s.replace(REDACT_NAMED_SECRET_RE, '[REDACTED-SECRET]');
  s = s.replace(REDACT_GENERIC_SECRET_RE, '$1$2[REDACTED-SECRET]$4');
  s = s.replace(REDACT_AUTH_HEADER_RE, '$1[REDACTED-SECRET]');
  return s;
}

/**
 * Produces a bounded single-line snippet with guaranteed fail-closed redaction:
 * raw matched PANs, SSNs, secrets, credentials, wire tags, URLs, IPs, emails,
 * and local filesystem paths are NEVER emitted.
 */
function redactSnippet(rawLine, category = 'static-gate', maxBytes = MAX_SNIPPET_BYTES) {
  const fallback = `[redacted ${slugifyRule(category, 'finding')} line]`;
  if (rawLine === null || rawLine === undefined) return fallback;

  let s = stripInvisibleChars(String(rawLine)).replace(/[\u2028\u2029]/g, ' ');
  // Redact secrets/DLP before stripping control characters so embedded control chars cannot split a secret token.
  s = redactDlpAndSecrets(s);
  s = s.replace(/[\r\n\t\u0000-\u001F\u007F]+/g, ' ');
  s = s.replace(WIRE_TAG_RE, '[wire-tag-redacted]');
  s = redactDlpAndSecrets(s);
  s = sanitizeText(s, Math.max(64, maxBytes * 2));

  if (findSensitiveViolation(s)) {
    s = s.replace(/[A-Za-z0-9+/_-]{12,}={0,2}/g, (tok) =>
      findSensitiveViolation(tok) ? '[REDACTED]' : tok
    );
    s = sanitizeText(s, Math.max(64, maxBytes * 2));
  }

  s = stripInvisibleChars(s).replace(/[\u2028\u2029]/g, ' ').replace(WIRE_TAG_RE, '[wire-tag-redacted]');
  s = s.replace(/\s{2,}/g, ' ').trim();
  const capped = truncateUtf8(s, maxBytes).text.trim();

  if (
    !capped ||
    findSourceDlpViolation(capped) ||
    findSecret(capped, 'full') ||
    findSensitiveViolation(capped)
  ) {
    return fallback;
  }
  return capped;
}

function formatSafeDisplayPath(absPath, cwd) {
  const baseCwd = path.resolve(cwd || process.cwd());
  const rel = path.relative(baseCwd, absPath).split(path.sep).join('/');
  if (
    rel &&
    !rel.startsWith('..') &&
    !path.isAbsolute(rel) &&
    !hasPathSensitiveLeak(rel) &&
    !/^(?:Users|home|private|var|tmp|etc)\//.test(rel)
  ) {
    return rel;
  }
  // Preserve immediate test/ or tests/ parent directory if present (safe, non-sensitive), else basename.
  const parentName = path.basename(path.dirname(absPath));
  const baseName = path.basename(absPath);
  const candidate =
    /^tests?$/i.test(parentName) && baseName ? `${parentName}/${baseName}` : baseName;
  const cleaned = candidate.replace(/[^A-Za-z0-9._/@-]/g, '_') || 'redacted-file';
  if (hasPathSensitiveLeak(cleaned)) {
    return 'redacted-file';
  }
  return cleaned;
}

function formatDetectPath(absPath, cwd) {
  const baseCwd = path.resolve(cwd || process.cwd());
  const rel = path.relative(baseCwd, absPath).split(path.sep).join('/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  const parentName = path.basename(path.dirname(absPath));
  const baseName = path.basename(absPath);
  return parentName ? `${parentName}/${baseName}` : baseName;
}

function isBinaryExtension(filePath) {
  const ext = path.extname(String(filePath || '')).toLowerCase();
  return Boolean(ext) && BINARY_EXTENSIONS.has(ext);
}

function isBinaryText(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  const sample = text.slice(0, BINARY_SAMPLE_CHARS);
  if (sample.includes('\0')) return true;
  if (sample.length < 32) return false;
  let suspicious = 0;
  for (let i = 0; i < sample.length; i += 1) {
    const code = sample.charCodeAt(i);
    if (
      code === 0xfffd ||
      (code >= 0x01 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f)
    ) {
      suspicious += 1;
    }
  }
  return suspicious / sample.length > 0.15;
}

function validateGitRef(rawBase) {
  if (typeof rawBase !== 'string') {
    throw new StaticGateAuditError('INVALID_GIT_REF', '--base must be a non-empty git ref string');
  }
  const ref = rawBase.trim();
  if (!ref || ref.startsWith('-') || hasControlChars(ref) || !SAFE_GIT_REF_RE.test(ref)) {
    throw new StaticGateAuditError(
      'INVALID_GIT_REF',
      `Invalid git ref for --base: ${sanitizeErrorMessage(ref, 64)}`
    );
  }
  return ref;
}

function buildScrubbedGitEnv(env = process.env) {
  const src = env && typeof env === 'object' ? env : process.env;
  const clean = {};
  for (const key of Object.keys(src)) {
    if (SCRUBBED_GIT_ENV_KEYS.has(key)) continue;
    if (/^(?:GIT_|LD_|DYLD_)/i.test(key)) continue;
    const val = src[key];
    if (typeof val === 'string') {
      clean[key] = val;
    }
  }
  clean.GIT_TERMINAL_PROMPT = '0';
  clean.GIT_PAGER = 'cat';
  clean.GIT_CONFIG_NOSYSTEM = '1';
  clean.GIT_CONFIG_GLOBAL = os.devNull;
  clean.LC_ALL = 'C';
  return clean;
}

function runGitDiffNameOnly(args, cwd, env) {
  const fullArgs = [
    '-c', 'core.fsmonitor=false',
    '-c', 'diff.external=',
    '-c', 'pager.diff=false',
    ...args,
  ];
  const res = spawnSync('git', fullArgs, {
    cwd,
    env: buildScrubbedGitEnv(env),
    shell: false,
    encoding: 'utf8',
    timeout: GIT_TIMEOUT_MS,
    maxBuffer: GIT_MAX_BUFFER_BYTES,
    windowsHide: true,
  });

  if (res.error) {
    throw new StaticGateAuditError(
      'GIT_DIFF_FAILED',
      `Failed to execute git diff: ${sanitizeErrorMessage(res.error.message || res.error)}`,
      null,
      2
    );
  }
  if (res.status !== 0) {
    const detail = sanitizeErrorMessage(res.stderr || `git exited with code ${res.status}`);
    throw new StaticGateAuditError('GIT_DIFF_FAILED', `git diff failed: ${detail}`, null, 2);
  }

  const rawOut = typeof res.stdout === 'string' ? res.stdout : '';
  if (!rawOut) return [];
  return rawOut
    .split('\0')
    .filter((entry) => entry.length > 0);
}

/**
 * Discovers changed files in a git workspace using `git diff --name-only` via
 * `spawnSync` (`shell: false`, scrubbed env, `-z`, `--no-ext-diff`, `--no-textconv`).
 */
function discoverGitDiffFiles(options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const env = options.env || process.env;
  const base =
    options.base !== undefined && options.base !== null && String(options.base).trim() !== ''
      ? validateGitRef(String(options.base))
      : null;

  const discovered = new Set();
  const baseFlags = ['diff', '--name-only', '--relative', '--diff-filter=ACMR', '-z', '--no-ext-diff', '--no-textconv'];

  if (base) {
    for (const p of runGitDiffNameOnly([...baseFlags, base, '--'], cwd, env)) {
      discovered.add(p);
    }
  } else {
    // Union of unstaged working-tree changes and staged index changes.
    for (const p of runGitDiffNameOnly([...baseFlags, '--'], cwd, env)) {
      discovered.add(p);
    }
    for (const p of runGitDiffNameOnly([...baseFlags, '--cached', '--'], cwd, env)) {
      discovered.add(p);
    }
  }

  const validated = [];
  for (const rel of discovered) {
    if (hasControlChars(rel) || isUncPath(rel) || path.isAbsolute(rel) || hasParentTraversalSegment(rel)) {
      throw new StaticGateAuditError(
        'PATH_TRAVERSAL',
        `Refusing unsafe path returned by git diff: ${sanitizeErrorMessage(rel, 64)}`
      );
    }
    const abs = path.resolve(cwd, rel);
    const checkRel = path.relative(cwd, abs);
    if (checkRel.startsWith('..') || path.isAbsolute(checkRel)) {
      throw new StaticGateAuditError(
        'PATH_TRAVERSAL',
        `git diff path escapes workspace root: ${sanitizeErrorMessage(rel, 64)}`
      );
    }
    validated.push(rel.split(path.sep).join('/'));
  }

  validated.sort();
  if (validated.length > MAX_TARGET_FILES) {
    throw new StaticGateAuditError(
      'TOO_MANY_FILES',
      `Discovered ${validated.length} diff files, exceeding cap of ${MAX_TARGET_FILES}`
    );
  }
  return validated;
}

function parseFilesCsv(filesInput) {
  let rawList;
  if (typeof filesInput === 'string') {
    rawList = filesInput.split(',');
  } else if (Array.isArray(filesInput)) {
    rawList = [];
    for (const item of filesInput) {
      if (typeof item !== 'string') {
        throw new StaticGateAuditError('INVALID_FILES', '--files entries must be non-empty strings');
      }
      rawList.push(...item.split(','));
    }
  } else {
    throw new StaticGateAuditError('INVALID_FILES', '--files must be a CSV string or array of file paths');
  }

  const cleaned = [];
  const seen = new Set();
  for (const entry of rawList) {
    const trimmed = String(entry || '').trim();
    if (!trimmed) continue;
    if (hasControlChars(trimmed) || isUncPath(trimmed)) {
      throw new StaticGateAuditError(
        'INVALID_PATH',
        `Target path contains forbidden control character or UNC prefix: ${sanitizeErrorMessage(trimmed, 64)}`
      );
    }
    if (hasParentTraversalSegment(trimmed)) {
      throw new StaticGateAuditError(
        'PATH_TRAVERSAL',
        `Refusing parent directory traversal in target path: ${sanitizeErrorMessage(trimmed, 64)}`
      );
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      cleaned.push(trimmed);
    }
  }

  if (cleaned.length === 0) {
    throw new StaticGateAuditError('INVALID_FILES', '--files must specify at least one file path');
  }
  if (cleaned.length > MAX_TARGET_FILES) {
    throw new StaticGateAuditError(
      'TOO_MANY_FILES',
      `Requested ${cleaned.length} files, exceeding cap of ${MAX_TARGET_FILES}`
    );
  }
  return cleaned;
}

// ============================================================================
// Single-Pass Multi-Finding Scanners (Reusing hooks/guard.js Detectors)
// ============================================================================

function maskOneDlpTokenOnLine(line, isSsn) {
  if (isSsn) {
    let replaced = false;
    const next = line.replace(REDACT_SSN_RE, (m) => {
      if (replaced) return m;
      replaced = true;
      return 'XXX-XX-XXXX';
    });
    return replaced ? next : '';
  }
  let replaced = false;
  const next = line.replace(REDACT_PAN_CANDIDATE_RE, (m, candidate) => {
    if (replaced) return m;
    const digits = String(candidate || '').replace(/[ -]/g, '');
    if (isKnownCardIinLocal(digits) && isLuhnValid(digits)) {
      replaced = true;
      return '4XXX-XXXX-XXXX-XXXX';
    }
    return m;
  });
  return replaced ? next : '';
}

function maskOneSecretOnLine(line, kind) {
  if (kind === 'private key') {
    const next = line.replace(REDACT_PRIVATE_KEY_SINGLE_RE, '[REDACTED-PRIVATE-KEY]');
    return next !== line ? next : '';
  }
  if (kind === 'credential assigned a literal value') {
    let replaced = false;
    const next = line.replace(REDACT_GENERIC_SECRET_RE, (m, p1, p2, val, p4) => {
      if (replaced || PLACEHOLDER_SECRET_RE.test(val)) return m;
      replaced = true;
      return `${p1}${p2}[REDACTED-SECRET]${p4}`;
    });
    return replaced ? next : '';
  }
  const singleRe =
    typeof kind === 'string' && Object.prototype.hasOwnProperty.call(NAMED_SECRET_SINGLE_BY_KIND, kind)
      ? NAMED_SECRET_SINGLE_BY_KIND[kind]
      : REDACT_NAMED_SECRET_SINGLE_RE;
  const next = line.replace(singleRe, '[REDACTED-SECRET]');
  return next !== line ? next : '';
}

function scanDlpFindings(content, origLines, displayFile) {
  const results = [];
  if (!findSourceDlpViolation(content)) return results;

  for (let i = 0; i < origLines.length && results.length < MAX_FINDINGS_PER_DETECTOR_PER_FILE; i += 1) {
    let cur = origLines[i];
    if (!cur) continue;
    for (let iter = 0; iter < 8 && results.length < MAX_FINDINGS_PER_DETECTOR_PER_FILE; iter += 1) {
      const hit = findSourceDlpViolation(cur);
      if (!hit) break;
      const isSsn = /SSN/i.test(String(hit.kind || ''));
      results.push({
        file: displayFile,
        line: i + 1,
        category: 'source-dlp',
        rule: isSsn ? 'real-format-ssn' : 'luhn-valid-pan',
        redactedSnippet: redactSnippet(origLines[i], 'source-dlp'),
      });
      const next = maskOneDlpTokenOnLine(cur, isSsn);
      if (next === cur) break;
      cur = next;
    }
  }
  return results;
}

function scanSecretFindings(content, origLines, displayFile) {
  const results = [];
  if (!findSecret(content, 'full')) return results;

  const masked = origLines.slice();
  for (let iter = 0; iter < MAX_FINDINGS_PER_DETECTOR_PER_FILE; iter += 1) {
    const hit = findSecret(masked.join('\n'), 'full');
    if (!hit) break;
    const lineIdx = Math.max(0, Math.min(origLines.length - 1, (hit.line || 1) - 1));
    results.push({
      file: displayFile,
      line: lineIdx + 1,
      category: 'secret',
      rule: normalizeSecretRule(hit.kind),
      redactedSnippet: redactSnippet(origLines[lineIdx], 'secret'),
    });
    const prevLine = masked[lineIdx];
    const nextLine = maskOneSecretOnLine(prevLine, hit.kind);
    masked[lineIdx] = nextLine !== prevLine ? nextLine : '';
    if (prevLine === '' && masked[lineIdx] === '') break;
  }
  return results;
}

function scanUnsafeCodeFindings(content, origLines, displayFile) {
  const results = [];
  if (!findUnsafeCode(content)) return results;

  const masked = origLines.slice();
  for (let iter = 0; iter < MAX_FINDINGS_PER_DETECTOR_PER_FILE; iter += 1) {
    const hit = findUnsafeCode(masked.join('\n'));
    if (!hit) break;
    const lineIdx = Math.max(0, Math.min(origLines.length - 1, (hit.line || 1) - 1));
    results.push({
      file: displayFile,
      line: lineIdx + 1,
      category: 'unsafe-code',
      rule: normalizeUnsafeRule(hit.kind),
      redactedSnippet: redactSnippet(origLines[lineIdx], 'unsafe-code'),
    });
    if (masked[lineIdx] === '') break;
    masked[lineIdx] = '';
  }
  return results;
}

function scanDomXssFindings(content, origLines, detectPath, displayFile) {
  const results = [];
  if (!findDynamicInnerHtml(content, detectPath)) return results;

  const masked = origLines.slice();
  for (let iter = 0; iter < MAX_FINDINGS_PER_DETECTOR_PER_FILE; iter += 1) {
    const hit = findDynamicInnerHtml(masked.join('\n'), detectPath);
    if (!hit) break;
    const lineIdx = Math.max(0, Math.min(origLines.length - 1, (hit.line || 1) - 1));
    results.push({
      file: displayFile,
      line: lineIdx + 1,
      category: 'dom-xss',
      rule: 'dynamic-innerhtml-sink',
      redactedSnippet: redactSnippet(origLines[lineIdx], 'dom-xss'),
    });
    // Replace only the sink property token so any block-comment terminator (*/ or -->) on this line stays intact.
    const prevLine = masked[lineIdx];
    const nextLine = prevLine.replace(/\.(?:inner|outer)HTML/g, '.__scanned__');
    if (nextLine === prevLine) break;
    masked[lineIdx] = nextLine;
  }
  return results;
}

function scanMockCheatFindings(content, origLines, detectPath, displayFile) {
  const results = [];
  if (!findHappyPathMockCheat(content, detectPath)) return results;

  const masked = origLines.slice();
  for (let iter = 0; iter < MAX_FINDINGS_PER_DETECTOR_PER_FILE; iter += 1) {
    const hit = findHappyPathMockCheat(masked.join('\n'), detectPath);
    if (!hit) break;
    const lineIdx = Math.max(0, Math.min(origLines.length - 1, (hit.line || 1) - 1));
    results.push({
      file: displayFile,
      line: lineIdx + 1,
      category: 'gate2-mock-cheat',
      rule: 'no-happy-path-mocks',
      redactedSnippet: redactSnippet(origLines[lineIdx], 'gate2-mock-cheat'),
    });
    if (masked[lineIdx] === '') break;
    masked[lineIdx] = '';
  }
  return results;
}

function compareFindings(a, b) {
  if (a.file !== b.file) return a.file < b.file ? -1 : 1;
  if (a.line !== b.line) return a.line - b.line;
  const catDiff = CATEGORY_ORDER.indexOf(a.category) - CATEGORY_ORDER.indexOf(b.category);
  if (catDiff !== 0) return catDiff;
  if (a.rule !== b.rule) return a.rule < b.rule ? -1 : 1;
  return 0;
}

/**
 * Deterministic in-memory scan of a single file's UTF-8 text across all 4 static gate domains:
 * (a) Source DLP (SSNs + Luhn-valid PANs), (b) Secrets & UNSAFE_CODE (TLS disabled),
 * (c) Dynamic .innerHTML/.outerHTML DOM XSS sinks, (d) Gate 2 No-Happy-Path-Mocks cheats.
 */
function auditText(content, targetPath, options = {}) {
  const text = String(content == null ? '' : content);
  const detectPath = String(targetPath || 'this file');
  const displayFile =
    typeof options.displayFile === 'string' && options.displayFile
      ? options.displayFile
      : formatSafeDisplayPath(path.resolve(options.cwd || process.cwd(), detectPath), options.cwd);

  if (!text) return [];
  const rawLines = text.split('\n');
  let clippedAny = false;
  const origLines = rawLines.map((line) => {
    if (line.length > MAX_AUDIT_LINE_LENGTH) {
      clippedAny = true;
      return line.slice(0, MAX_AUDIT_LINE_LENGTH);
    }
    return line;
  });
  const scanText = clippedAny ? origLines.join('\n') : text;

  const rawFindings = [
    ...scanDlpFindings(scanText, origLines, displayFile),
    ...scanSecretFindings(scanText, origLines, displayFile),
    ...scanUnsafeCodeFindings(scanText, origLines, displayFile),
    ...scanDomXssFindings(scanText, origLines, detectPath, displayFile),
    ...scanMockCheatFindings(scanText, origLines, detectPath, displayFile),
  ];

  rawFindings.sort(compareFindings);

  // Deduplicate identical (file, line, category, rule) findings and cap per-file findings.
  const deduped = [];
  const seen = new Set();
  for (const item of rawFindings) {
    const key = `${item.file}\0${item.line}\0${item.category}\0${item.rule}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(item);
    if (deduped.length >= MAX_FINDINGS_PER_FILE) break;
  }
  return deduped;
}

/**
 * Safely inspects and audits one file on disk:
 * - Rejects ancestor and leaf symlinks fail-closed (SYMLINK_REJECTED)
 * - Skips oversized (> 1 MiB) and binary files cleanly
 * - Reads bounded regular files via lib/fs-safe.js readRegularFileBounded (O_NOFOLLOW)
 */
function auditFile(rawFilePath, options = {}) {
  if (typeof rawFilePath !== 'string' || !rawFilePath.trim()) {
    throw new StaticGateAuditError('INVALID_PATH', 'Target file path must be a non-empty string');
  }
  if (hasControlChars(rawFilePath) || isUncPath(rawFilePath)) {
    throw new StaticGateAuditError('INVALID_PATH', 'Target file path contains forbidden control chars or UNC prefix');
  }
  if (hasParentTraversalSegment(rawFilePath)) {
    throw new StaticGateAuditError('PATH_TRAVERSAL', 'Refusing parent directory traversal in target path');
  }

  const cwd = path.resolve(options.cwd || process.cwd());
  const maxFileBytes =
    Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0
      ? Math.min(options.maxFileBytes, MAX_FILE_BYTES)
      : MAX_FILE_BYTES;
  const maxTotalBytes =
    Number.isInteger(options.maxTotalBytes) && options.maxTotalBytes > 0
      ? Math.min(options.maxTotalBytes, MAX_TOTAL_AUDIT_BYTES)
      : MAX_TOTAL_AUDIT_BYTES;
  const deadlineMs =
    Number.isFinite(options.deadlineMs) && options.deadlineMs > 0
      ? Math.max(50, Math.min(120000, Math.floor(options.deadlineMs)))
      : DEFAULT_AUDIT_DEADLINE_MS;
  const deadlineAt = Date.now() + deadlineMs;
  const allowMissing = options.allowMissing === true;
  const allowNonRegularSkip = options.allowNonRegularSkip === true;

  const absPath = path.isAbsolute(rawFilePath)
    ? path.resolve(rawFilePath)
    : path.resolve(cwd, rawFilePath);

  const displayFile = formatSafeDisplayPath(absPath, cwd);
  const detectPath = formatDetectPath(absPath, cwd);

  // Check ancestor symlinks BEFORE statting or skipping by extension/size.
  try {
    assertNoAncestorSymlinks(absPath, 'audit target');
  } catch (err) {
    throw wrapFsError(err, 'SYMLINK_REJECTED');
  }

  let st;
  try {
    st = fs.lstatSync(absPath);
  } catch (err) {
    if (err && err.code === 'ENOENT' && allowMissing) {
      return { scanned: false, skipped: true, skipReason: 'missing', file: displayFile, findings: [] };
    }
    throw wrapFsError(err, 'FILE_NOT_FOUND');
  }

  if (st.isSymbolicLink()) {
    throw new StaticGateAuditError('SYMLINK_REJECTED', `Refusing symlink at audit target: ${displayFile}`);
  }
  if (!st.isFile()) {
    if (allowNonRegularSkip) {
      return { scanned: false, skipped: true, skipReason: 'non-regular', file: displayFile, findings: [] };
    }
    throw new StaticGateAuditError('NOT_REGULAR_FILE', `Expected regular file at audit target: ${displayFile}`);
  }
  if (st.size > maxFileBytes) {
    return { scanned: false, skipped: true, skipReason: 'oversized', file: displayFile, findings: [] };
  }
  if (isBinaryExtension(absPath)) {
    return { scanned: false, skipped: true, skipReason: 'binary', file: displayFile, findings: [], bytesRead: 0 };
  }
  if (options.skipLockfiles === true && LOCKFILE_BASENAMES.has(path.basename(absPath).toLowerCase())) {
    return { scanned: false, skipped: true, skipReason: 'lockfile', file: displayFile, findings: [], bytesRead: 0 };
  }

  let content;
  try {
    content = readRegularFileBounded(absPath, maxFileBytes, 'audit target');
  } catch (err) {
    const msg = String((err && err.message) || err || '');
    if (/symlink/i.test(msg) || (err && err.code === 'ELOOP')) {
      throw wrapFsError(err, 'SYMLINK_REJECTED');
    }
    if (/exceeds .* limit/i.test(msg)) {
      return { scanned: false, skipped: true, skipReason: 'oversized', file: displayFile, findings: [], bytesRead: 0 };
    }
    if (err && err.code === 'ENOENT' && allowMissing) {
      return { scanned: false, skipped: true, skipReason: 'missing', file: displayFile, findings: [], bytesRead: 0 };
    }
    throw wrapFsError(err, 'READ_FAILED');
  }

  const bytesRead = Buffer.byteLength(content, 'utf8');
  if (isBinaryText(content)) {
    return { scanned: false, skipped: true, skipReason: 'binary', file: displayFile, findings: [], bytesRead };
  }

  const findings = auditText(content, detectPath, { cwd, displayFile });
  return { scanned: true, skipped: false, skipReason: null, file: displayFile, findings, bytesRead };
}

// ============================================================================
// Bounded <= 8 KiB Summary Serialization & Optional Atomic --out Export
// ============================================================================

function scrubFindingsForOpsec(findings) {
  return (findings || []).map((f) => {
    const serialized = JSON.stringify(f);
    if (hasAnySensitiveLeak(serialized, f) || hasPathSensitiveLeak(f.file)) {
      return {
        file: hasPathSensitiveLeak(f.file) ? 'redacted-file' : f.file,
        line: f.line,
        category: f.category,
        rule: f.rule,
        redactedSnippet: hasAnySensitiveLeak(f.redactedSnippet)
          ? `[redacted ${slugifyRule(f.category, 'finding')} line]`
          : f.redactedSnippet,
      };
    }
    return f;
  });
}

function finalizeSummaryBytes(summary) {
  let json = JSON.stringify(summary);
  let bytes = Buffer.byteLength(json, 'utf8');
  for (let i = 0; i < 4; i += 1) {
    if (summary.outputBytes === bytes) break;
    summary.outputBytes = bytes;
    json = JSON.stringify(summary);
    bytes = Buffer.byteLength(json, 'utf8');
  }
  return { json, bytes };
}

function enforceSummaryBudgetAndOpsec(summary, maxBytes = MAX_AUDIT_SUMMARY_BYTES) {
  const effectiveMax =
    Number.isInteger(maxBytes) && maxBytes >= 256
      ? Math.min(maxBytes, MAX_AUDIT_SUMMARY_BYTES)
      : MAX_AUDIT_SUMMARY_BYTES;
  const budget = effectiveMax - 1; // Reserve 1 byte for trailing LF

  let { json, bytes } = finalizeSummaryBytes(summary);

  const trimToBudget = () => {
    if (bytes > budget && Array.isArray(summary.findings) && summary.findings.length > 0) {
      const full = summary.findings;
      summary.truncated = true;
      let lo = 0;
      let hi = full.length;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        summary.findings = full.slice(0, mid);
        const probe = finalizeSummaryBytes(summary);
        if (probe.bytes <= budget) lo = mid;
        else hi = mid - 1;
      }
      summary.findings = full.slice(0, lo);
      ({ json, bytes } = finalizeSummaryBytes(summary));
    }
    if (bytes > budget && typeof summary.outPath === 'string' && summary.outPath.length > 48) {
      summary.outPath = truncateUtf8(summary.outPath, 48).text;
      summary.truncated = true;
      ({ json, bytes } = finalizeSummaryBytes(summary));
    }
    if (bytes > budget && typeof summary.base === 'string' && summary.base.length > 48) {
      summary.base = truncateUtf8(summary.base, 48).text;
      summary.truncated = true;
      ({ json, bytes } = finalizeSummaryBytes(summary));
    }
  };

  trimToBudget();

  // Fail-closed JSON-wide OPSEC/secret/DLP sweep so zero raw sensitive values can ever escape.
  if (
    hasAnySensitiveLeak(json, summary) ||
    (summary.outPath && hasPathSensitiveLeak(summary.outPath)) ||
    (summary.base && hasPathSensitiveLeak(summary.base))
  ) {
    summary.findings = scrubFindingsForOpsec(summary.findings);
    if (summary.outPath && hasPathSensitiveLeak(summary.outPath)) {
      summary.outPath = 'redacted.json';
    }
    if (summary.base && hasPathSensitiveLeak(summary.base)) {
      summary.base = '[redacted-ref]';
    }
    ({ json, bytes } = finalizeSummaryBytes(summary));
    trimToBudget();

    if (hasAnySensitiveLeak(json, summary)) {
      throw new StaticGateAuditError(
        'OUTPUT_OPSEC_VIOLATION',
        'Refusing to emit audit output containing residual sensitive material',
        null,
        1
      );
    }
  }

  if (bytes > budget) {
    throw new StaticGateAuditError(
      'OUTPUT_BUDGET_EXCEEDED',
      `Audit summary (${bytes} bytes) exceeds budget (${budget} bytes)`,
      null,
      1
    );
  }

  return summary;
}

function enforceSummaryOpsecOnly(summary) {
  let json = JSON.stringify(summary);
  if (
    hasAnySensitiveLeak(json, summary) ||
    (summary.outPath && hasPathSensitiveLeak(summary.outPath)) ||
    (summary.base && hasPathSensitiveLeak(summary.base))
  ) {
    summary.findings = scrubFindingsForOpsec(summary.findings);
    if (summary.outPath && hasPathSensitiveLeak(summary.outPath)) {
      summary.outPath = 'redacted.json';
    }
    if (summary.base && hasPathSensitiveLeak(summary.base)) {
      summary.base = '[redacted-ref]';
    }
    json = JSON.stringify(summary);
    if (hasAnySensitiveLeak(json, summary)) {
      throw new StaticGateAuditError(
        'OUTPUT_OPSEC_VIOLATION',
        'Refusing to emit audit output containing residual sensitive material',
        null,
        1
      );
    }
  }
  return summary;
}

function serializeAuditSummaryToon(summary, maxBytes = MAX_AUDIT_SUMMARY_BYTES) {
  const effectiveMax =
    Number.isInteger(maxBytes) && maxBytes >= 256
      ? Math.min(maxBytes, MAX_AUDIT_SUMMARY_BYTES)
      : MAX_AUDIT_SUMMARY_BYTES;
  const payload = summary && typeof summary === 'object' ? { ...summary } : { status: 'ERROR' };
  delete payload.outputBytes;
  enforceSummaryOpsecOnly(payload);
  const encoded = `${capToonPayload(payload, effectiveMax - 1)}\n`;
  if (hasAnySensitiveLeak(encoded, payload)) {
    throw new StaticGateAuditError(
      'OUTPUT_OPSEC_VIOLATION',
      'Refusing to emit TOON audit output containing residual sensitive material',
      null,
      1
    );
  }
  if (Buffer.byteLength(encoded, 'utf8') > effectiveMax) {
    throw new StaticGateAuditError(
      'OUTPUT_BUDGET_EXCEEDED',
      `TOON audit summary exceeds budget (${effectiveMax} bytes)`,
      null,
      1
    );
  }
  return encoded;
}

function writeOptionalReportOut(outPathRaw, cwd, fullReport) {
  if (typeof outPathRaw !== 'string' || !outPathRaw.trim()) {
    throw new StaticGateAuditError('INVALID_PATH', '--out path must be a non-empty string');
  }
  if (hasControlChars(outPathRaw) || isUncPath(outPathRaw)) {
    throw new StaticGateAuditError('INVALID_PATH', '--out path contains forbidden control chars or UNC prefix');
  }
  const baseCwd = path.resolve(cwd || process.cwd());
  const absOut = path.isAbsolute(outPathRaw)
    ? path.resolve(outPathRaw)
    : path.resolve(baseCwd, outPathRaw);
  try {
    assertNotProtectedOutputPath(absOut, 'static gate audit report');
  } catch (err) {
    throw new StaticGateAuditError('PATH_TRAVERSAL', sanitizeErrorMessage(err && err.message ? err.message : String(err)), null, 2);
  }
  const serialized = JSON.stringify(fullReport, null, 2) + '\n';
  if (hasAnySensitiveLeak(serialized, fullReport)) {
    throw new StaticGateAuditError(
      'OUTPUT_OPSEC_VIOLATION',
      'Refusing to write audit report containing residual sensitive material',
      null,
      1
    );
  }
  try {
    writeAtomicNoFollow(absOut, serialized, 'static gate audit report', 0o600);
  } catch (err) {
    throw wrapFsError(err, 'INVALID_PATH');
  }
  return formatSafeDisplayPath(absOut, baseCwd);
}

/**
 * Runs a deterministic static Gate 2 / DLP / Secret / Unsafe-Code / DOM-XSS audit over
 * explicit `--files` or git-diff targets and returns a compact <= 8 KiB sanitized summary.
 */
function auditDiff(options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const env = options.env || process.env;
  let outputFormat = 'json';
  try {
    outputFormat = parseOutputFormatFlag(options.format, 'json');
  } catch (err) {
    throw new StaticGateAuditError('USAGE_ERROR', err && err.message ? err.message : String(err), null, 2);
  }
  const maxBytes =
    Number.isInteger(options.maxBytes) && options.maxBytes >= 256
      ? Math.min(options.maxBytes, MAX_AUDIT_SUMMARY_BYTES)
      : MAX_AUDIT_SUMMARY_BYTES;
  const maxFileBytes =
    Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0
      ? Math.min(options.maxFileBytes, MAX_FILE_BYTES)
      : MAX_FILE_BYTES;
  const maxTotalBytes =
    Number.isInteger(options.maxTotalBytes) && options.maxTotalBytes > 0
      ? Math.min(options.maxTotalBytes, MAX_TOTAL_AUDIT_BYTES)
      : MAX_TOTAL_AUDIT_BYTES;
  const deadlineMs =
    Number.isFinite(options.deadlineMs) && options.deadlineMs > 0
      ? Math.max(50, Math.min(120000, Math.floor(options.deadlineMs)))
      : DEFAULT_AUDIT_DEADLINE_MS;
  const deadlineAt = Date.now() + deadlineMs;

  const hasExplicitFiles =
    options.files !== undefined && options.files !== null &&
    (Array.isArray(options.files) ? true : String(options.files).trim() !== '');

  let mode;
  let validatedBase = null;
  let targetFiles;

  if (hasExplicitFiles) {
    mode = 'files';
    targetFiles = parseFilesCsv(options.files);
  } else {
    mode = 'git-diff';
    if (options.base !== undefined && options.base !== null && String(options.base).trim() !== '') {
      validatedBase = validateGitRef(String(options.base));
    }
    targetFiles = discoverGitDiffFiles({ cwd, base: validatedBase, env });
  }

  // Resolve and deduplicate targets in deterministic order.
  const orderedTargets = [];
  const seenAbs = new Set();
  for (const raw of targetFiles) {
    const abs = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(cwd, raw);
    if (seenAbs.has(abs)) continue;
    seenAbs.add(abs);
    orderedTargets.push({ raw, abs, key: formatSafeDisplayPath(abs, cwd) });
  }
  orderedTargets.sort((a, b) => (a.key === b.key ? (a.abs < b.abs ? -1 : 1) : a.key < b.key ? -1 : 1));

  let filesScanned = 0;
  let filesSkipped = 0;
  let totalBytesRead = 0;
  let scanBudgetTruncated = false;
  const allFindings = [];
  const countsByCategory = {
    'source-dlp': 0,
    secret: 0,
    'unsafe-code': 0,
    'dom-xss': 0,
    'gate2-mock-cheat': 0,
  };

  for (const target of orderedTargets) {
    if (totalBytesRead >= maxTotalBytes || Date.now() >= deadlineAt) {
      filesSkipped += 1;
      scanBudgetTruncated = true;
      continue;
    }
    const remainingBytes = Math.max(1, maxTotalBytes - totalBytesRead);
    const effectiveFileCap = Math.min(maxFileBytes, remainingBytes);
    const res = auditFile(target.raw, {
      cwd,
      maxFileBytes: effectiveFileCap,
      allowMissing: mode === 'git-diff',
      allowNonRegularSkip: mode === 'git-diff',
      skipLockfiles: mode === 'git-diff',
    });
    if (Number.isFinite(res.bytesRead) && res.bytesRead > 0) {
      totalBytesRead += res.bytesRead;
    }
    if (res.skipped) {
      filesSkipped += 1;
      if (res.skipReason === 'oversized' && effectiveFileCap < maxFileBytes) {
        scanBudgetTruncated = true;
      }
      continue;
    }
    filesScanned += 1;
    for (const f of res.findings) {
      allFindings.push(f);
      if (Object.prototype.hasOwnProperty.call(countsByCategory, f.category)) {
        countsByCategory[f.category] += 1;
      }
    }
  }

  allFindings.sort(compareFindings);
  const sanitizedFindings = scrubFindingsForOpsec(allFindings);
  const safeBase = validatedBase && hasPathSensitiveLeak(validatedBase) ? '[redacted-ref]' : validatedBase;

  const faultCount = sanitizedFindings.length;
  const status = faultCount > 0 ? 'FAULT' : 'BULLETPROOF';

  const requestedOut = options.outPath !== undefined ? options.outPath : options.out;
  let safeOutPath = null;
  if (requestedOut !== undefined && requestedOut !== null && requestedOut !== '') {
    safeOutPath = writeOptionalReportOut(requestedOut, cwd, {
      kind: 'static-gate-audit',
      status,
      mode,
      ...(safeBase ? { base: safeBase } : {}),
      filesScanned,
      filesSkipped,
      faultCount,
      countsByCategory,
      findings: sanitizedFindings,
    });
  }

  const summary = {
    kind: 'static-gate-audit',
    status,
    mode,
    ...(safeBase ? { base: safeBase } : {}),
    filesScanned,
    filesSkipped,
    faultCount,
    countsByCategory,
    ...(safeOutPath ? { outPath: safeOutPath } : {}),
    truncated: scanBudgetTruncated,
    ...(outputFormat === 'json' ? { outputBytes: 0 } : {}),
    findings: [],
  };

  if (outputFormat === 'toon') {
    summary.findings = sanitizedFindings.slice();
    return enforceSummaryOpsecOnly(summary);
  }

  const budget = maxBytes - 1;
  if (sanitizedFindings.length > 0) {
    summary.findings = sanitizedFindings.slice();
    if (finalizeSummaryBytes(summary).bytes > budget) {
      summary.truncated = true;
      let lo = 0;
      let hi = sanitizedFindings.length;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        summary.findings = sanitizedFindings.slice(0, mid);
        if (finalizeSummaryBytes(summary).bytes <= budget) lo = mid;
        else hi = mid - 1;
      }
      summary.findings = sanitizedFindings.slice(0, lo);
    }
  }
  if (summary.findings.length < sanitizedFindings.length) {
    summary.truncated = true;
  }

  return enforceSummaryBudgetAndOpsec(summary, maxBytes);
}

// ============================================================================
// Standalone CLI Support (`node engine/static-gate-audit.js ...`)
// ============================================================================

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = { json: true, outputFormat: 'json' };
  let explicitJson = false;
  let explicitToon = false;
  let rawFormat;

  for (let i = 0; i < args.length; i += 1) {
    const tok = String(args[i]);
    if (tok === '--help' || tok === '-h') {
      opts.help = true;
      continue;
    }
    if (tok === '--json') {
      explicitJson = true;
      opts.json = true;
      continue;
    }
    if (tok === '--toon') {
      explicitToon = true;
      continue;
    }
    const eqIdx = tok.indexOf('=');
    const flag = eqIdx > 0 ? tok.slice(0, eqIdx) : tok;
    const inlineVal = eqIdx > 0 ? tok.slice(eqIdx + 1) : null;

    const readValue = () => {
      if (inlineVal !== null) return inlineVal;
      if (i + 1 >= args.length) {
        throw new StaticGateAuditError('USAGE_ERROR', `Missing value for flag ${flag}`);
      }
      i += 1;
      return String(args[i]);
    };

    if (flag === '--files') {
      const val = readValue();
      opts.files = opts.files ? `${opts.files},${val}` : val;
    } else if (flag === '--base') {
      opts.base = readValue();
    } else if (flag === '--cwd') {
      opts.cwd = readValue();
    } else if (flag === '--out') {
      opts.out = readValue();
    } else if (flag === '--format') {
      rawFormat = readValue();
    } else if (flag === '--max-bytes') {
      const n = Number(readValue());
      if (!Number.isInteger(n) || n < 256 || n > MAX_AUDIT_SUMMARY_BYTES) {
        throw new StaticGateAuditError(
          'USAGE_ERROR',
          `--max-bytes must be an integer between 256 and ${MAX_AUDIT_SUMMARY_BYTES}`
        );
      }
      opts.maxBytes = n;
    } else {
      throw new StaticGateAuditError(
        'USAGE_ERROR',
        `Unknown argument: ${sanitizeErrorMessage(tok, 48)}`
      );
    }
  }
  try {
    opts.outputFormat = resolveOutputFormat({
      format: rawFormat,
      toon: explicitToon,
      json: explicitJson,
      defaultFormat: 'json',
    });
  } catch (err) {
    throw new StaticGateAuditError(
      'USAGE_ERROR',
      err instanceof ToonFormatError ? err.message : sanitizeErrorMessage(err),
      null,
      2
    );
  }
  opts.json = opts.outputFormat === 'json';
  if (opts.files && opts.base) {
    throw new StaticGateAuditError('USAGE_ERROR', '--files and --base cannot be combined');
  }
  return opts;
}

if (require.main === module) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help) {
      const helpObj = {
        name: 'static-gate-audit',
        usage: 'node engine/static-gate-audit.js [--files <csv>] [--base <git-ref>] [--cwd <dir>] [--out <path>] [--json|--format <json|toon>|--toon]',
        maxSummaryBytes: MAX_AUDIT_SUMMARY_BYTES,
        maxFileBytes: MAX_FILE_BYTES,
      };
      if (opts.outputFormat === 'toon') {
        process.stdout.write(`${capToonPayload(helpObj, MAX_AUDIT_SUMMARY_BYTES - 1)}\n`);
      } else {
        process.stdout.write(JSON.stringify(helpObj) + '\n');
      }
      process.exitCode = 0;
    } else {
      const summary = auditDiff({
        files: opts.files,
        base: opts.base,
        cwd: opts.cwd || process.cwd(),
        out: opts.out,
        maxBytes: opts.maxBytes,
        format: opts.outputFormat,
        env: process.env,
      });
      if (opts.outputFormat === 'toon') {
        process.stdout.write(serializeAuditSummaryToon(summary, opts.maxBytes || MAX_AUDIT_SUMMARY_BYTES));
      } else {
        process.stdout.write(JSON.stringify(summary) + '\n');
      }
      process.exitCode = summary.status === 'FAULT' ? 1 : 0;
    }
  } catch (err) {
    const code = err instanceof StaticGateAuditError ? err.code : 'AUDIT_ERROR';
    const exitCode = err && typeof err.exitCode === 'number' ? err.exitCode : 1;
    const errPayload = {
      status: 'ERROR',
      code,
      message: sanitizeErrorMessage((err && err.message) || err),
    };
    process.stderr.write(JSON.stringify(errPayload) + '\n');
    process.exitCode = exitCode;
  }
}

module.exports = {
  MAX_FILE_BYTES,
  MAX_AUDIT_SUMMARY_BYTES,
  MAX_TARGET_FILES,
  BINARY_EXTENSIONS,
  StaticGateAuditError,
  isBinaryExtension,
  isBinaryText,
  validateGitRef,
  buildScrubbedGitEnv,
  discoverGitDiffFiles,
  parseFilesCsv,
  redactSnippet,
  auditText,
  auditFile,
  auditDiff,
  runStaticGateAudit: auditDiff,
  serializeAuditSummaryToon,
  parseCliArgs,
};
