'use strict';
// Single-owner .edgelord.json campaign store, cross-boundary bridge target selector from .neckbeard.json,
// strict censorship guard, 5-Character Crew peer discovery, and .rainmaker-inbox.jsonl fault logger.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const { execFileSync, spawnSync } = require('child_process');
const {
  assertNoAncestorSymlinks,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
  appendFileNoFollow,
} = require('../lib/fs-safe');
const { normalizePersona, personaDisplayName, DEFAULT_PERSONA, configBase } = require('./lib');
const { CREW_PIPELINE_ORDER, CREW_STORE_FILES } = require('./ensemble');

const MAX_STORE_JSON_BYTES = 1024 * 1024;
const MAX_JSONL_BYTES = 4 * 1024 * 1024;
const MAX_INBOX_RECORD_BYTES = 4096;
const MAX_FALLBACK_SCAN_BYTES = 32768;

const CREW_PEER_FILES = Object.freeze(
  CREW_PIPELINE_ORDER.reduce((acc, id) => {
    if (id !== 'edgelord') acc[id] = CREW_STORE_FILES[id];
    return acc;
  }, {})
);
const RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl';
const MAX_FAULT_ROUNDS = 3;
const SAFE_PATH = /^[\w.@+\/-]+$/;
const ALLOWED_SINKS = new Set([
  'http-in', 'cli-in', 'webhook-in', 'http-out', 'ci',
  'auth', 'sql', 'fs', 'proc', 'serde', 'crypto', 'env', 'ai',
]);
const ALLOWED_OUTCOMES = new Set(['blocked', 'fault', 'breach', 'verified', 'bulletproof']);

function isFaultOutcome(outcome) {
  return outcome === 'fault' || outcome === 'breach';
}

const FALLBACK_SKIP_DIRS = new Set([
  'node_modules', '.git', 'test', 'tests', 'dist', 'build', 'coverage',
  '.ai-audit', '.maestro', '.claude-plugin', '.codex-plugin', '.grok-plugin',
  '.github', '.opencode', 'assets', 'vendor', '__pycache__', '.venv', 'target',
]);
const FALLBACK_SKIP_FILES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock',
  'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'poetry.lock', 'Pipfile.lock', 'go.sum',
]);
const SOURCE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rs|rb|php|java|kt|cs|sh)$/i;
const TEST_FILE_RE = /(?:\.(?:test|spec|min|bundle)\.[a-z0-9]+$|^(?:test|tests)\/)/i;
const MAX_FALLBACK_TOTAL_BYTES = 4 * 1024 * 1024;
const MAX_FALLBACK_WALK_ENTRIES = 10000;
const DEFAULT_FALLBACK_DEADLINE_MS = 2000;

const EXTERNAL_INGRESS_DETECTORS = [
  ['http-in', /\b(?:app|router)\.(?:get|post|put|patch|delete|use|all)\s*\(|\bcreateServer\s*\(|\bhttp\.Server\b|\bexpress\s*\(|\bfastify\b|\breq\.(?:body|query|params|headers)\b|\b(?:@app\.route|@router\.(?:get|post|put|delete)|http\.HandleFunc)\b/],
  ['cli-in', /\bprocess\.(?:argv|stdin)\b|\breadline\b|\bparseArgs\b|\bcommander\b|\byargs\b|\bos\.Args\b|\bsys\.argv\b|\bargparse\b|\bflag\.Parse\b|\breadInput\s*\(/],
  ['webhook-in', /\bwebhook\b|\bx-hub-signature|\bstripe-signature\b|\bslack-signature\b|\bverifyWebhook\b/i],
];

const EXTERNAL_EGRESS_DETECTORS = [
  ['http-out', /\bfetch\s*\(|\baxios\b|\bhttps?\.request\s*\(|\bgot\s*\(|\brequests\.(?:get|post|put|delete)\b|\bhttp\.Get\b|\burllib\.request\b|\bWebSocket\b/],
];

const INTERNAL_SINK_DETECTORS = [
  ['auth', /\b(?:verifyToken|authorize\w*|authenticate\w*|jwt|bcrypt|argon2|passport|session|cookie|bearer|permission|rbac|acl|checkAuth)\b/i],
  ['sql', /\b(?:SELECT\s+[^\n;]{1,200}\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE)\b|\b(?:prisma|knex|sequelize|typeorm|drizzle|pg|mysql2?|sqlite3?|better-sqlite3)\b|\.(?:query|execute)\s*\(/i],
  ['fs', /\b(?:node:)?fs\b|\b(?:readFileSync|writeFileSync|appendFileSync|unlinkSync|rmSync|mkdirSync|readdirSync|realpathSync|createReadStream|createWriteStream|openSync|renameSync)\b|\bos\.(?:Open|Create|ReadFile|WriteFile|Remove)\b/],
  ['serde', /\bJSON\.(?:parse|stringify)\b|\b(?:yaml|toml)\.(?:parse|load|safeLoad|dump)\b|\bpickle\.loads?\b|\bxml2js\b|\bprotobuf\b|\bmsgpack\b/],
  ['proc', /\bchild_process\b|\b(?:execSync|execFileSync|spawnSync|spawn|exec|execFile|fork)\s*\(|\bsubprocess\.(?:run|Popen|call)\b|\bos\/exec\b|\bexec\.Command\b/],
  ['crypto', /\b(?:node:)?crypto\b|\b(?:createHash|createHmac|createCipheriv|createDecipheriv|randomBytes|scrypt|pbkdf2|timingSafeEqual|subtle\.digest)\b/],
  ['env', /\bprocess\.env\b|\bos\.environ\b|\bos\.Getenv\b|\bdotenv\b/],
  ['ai', /\b(?:openai|anthropic|gemini|bedrock|ollama|langchain|llm)\b|\b(?:chat\.completions|messages\.create|generateContent|invoke_subagent|additionalContext|hookSpecificOutput|systemPrompt)\b/i],
];

// Multi-View RT-GATE-01 De-obfuscation Bounds (catches JSON unicode escapes, percent-encoding, confusables, and Base64 secrets).
const MAX_GUARD_INPUT_BYTES = 512 * 1024;
const MAX_DECODE_DEPTH = 3;
const MAX_BASE64_CANDIDATES = 128;
const MAX_BASE64_DECODED_BYTES = 4096;

const INVISIBLE_OBFUSCATION_RE =
  /[\u0000\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const CONFUSABLE_MAP = {
  '\u2215': '/',
  '\u2044': '/',
  '\u29F8': '/',
  '\uFF0F': '/',
  '\u29F5': '\\',
  '\u29F9': '\\',
  '\uFE68': '\\',
  '\uFF3C': '\\',
  '\u2024': '.',
  '\u3002': '.',
  '\uFF0E': '.',
  '\uFF61': '.',
  '\u2010': '-',
  '\u2011': '-',
  '\u2012': '-',
  '\u2013': '-',
  '\u2014': '-',
  '\u2015': '-',
  '\u2212': '-',
  '\uFE58': '-',
  '\uFE63': '-',
  '\uFF0D': '-',
};
const CONFUSABLE_RE =
  /[\u2215\u2044\u29F8\uFF0F\u29F5\u29F9\uFE68\uFF3C\u2024\u3002\uFF0E\uFF61\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]/g;

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const BASE64_SPAN_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;
const STD_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const URL_BASE64_RE = /^[A-Za-z0-9_-]+={0,2}$/;

// Built dynamically so zero literal local-home path substrings exist in tracked source files.
const LOCAL_POSIX_ROOTS = ['Users', 'home', 'private', 'var/folders', 'root', 'Volumes'];
const LOCAL_POSIX_PATH_SRC =
  `(?:^|[\\s"'(=:,\\[{])(?<!\\/)\\/{1,3}` +
  `(?:${LOCAL_POSIX_ROOTS.map((p) => p.replace('/', '\\/')).join('|')})\\/[^\\s"'<>),\\]}]+` +
  `|(?:^|[\\s"'(=:,\\[{])~(?:[A-Za-z0-9._-]{1,64})?\\/[^\\s"'<>),\\]}]+`;
const LOCAL_WIN_PATH_SRC = '(?:\\\\\\\\\\?\\\\|//\\?/)?\\b[A-Za-z]:(?:\\\\{1,4}|/)[^\\s"\'<>),\\]}]+';

// Universal censorship pattern: blocks URLs/URIs, IPv4, IPv6, UNC paths, emails, internal hostnames, absolute local paths, and real tokens.
// Uses negative lookbehinds and bounded quantifiers to guarantee O(N) linear time (zero polynomial ReDoS).
const SENSITIVE_TEXT = new RegExp(
  '(?:' +
    '(?:https?|wss?|ssh|ftp|postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis(?:s)?):\\/\\/\\S+' +
    '|\\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F:.]{0,15}\\]' +
    '|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F:.]{0,24}' +
    '|(?<!:)::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F:.]{1,24}' +
    '|\\b(?:fe80|2001:0?db8|fc00|fd[0-9a-fA-F]{2}):[0-9a-fA-F:.]{1,39}' +
    '|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\\b' +
    '|(?<!\\\\)\\\\\\\\(?:\\\\\\\\)?[A-Za-z0-9_.-]{1,64}(?:\\\\{1,2}[A-Za-z0-9_.$+-]{1,128}){1,8}' +
    '|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b' +
    '|(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})+\\b' +
    '|(?<![A-Za-z0-9_-])[A-Za-z0-9-]{1,63}\\.(?:internal|corp|local|lan|amazonaws\\.com|rds\\.amazonaws\\.com|svc\\.cluster\\.local)\\b' +
    '|' + LOCAL_POSIX_PATH_SRC +
    '|' + LOCAL_WIN_PATH_SRC +
    '|-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----' +
    '|\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b' +
    '|(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})\\b' +
  ')',
  'gi'
);

function stripInvisibleChars(input) {
  return String(input == null ? '' : input).replace(INVISIBLE_OBFUSCATION_RE, '');
}

function normalizeUnicode(input) {
  return stripInvisibleChars(input)
    .normalize('NFKC')
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch);
}

function decodeJsonEscapesOnce(input) {
  const s = String(input == null ? '' : input);
  const len = s.length;
  let out = '';
  let i = 0;

  while (i < len) {
    if (s[i] === '\\' && i + 1 < len) {
      const next = s[i + 1];
      if (next === 'u' || next === 'U') {
        if (s[i + 2] === '{') {
          const closeIdx = s.indexOf('}', i + 3);
          if (closeIdx > i + 3 && closeIdx - (i + 3) <= 6) {
            const hex = s.slice(i + 3, closeIdx);
            if (/^[0-9A-Fa-f]+$/.test(hex)) {
              const cp = parseInt(hex, 16);
              if (cp >= 0 && cp <= 0x10ffff) {
                out += String.fromCodePoint(cp);
                i = closeIdx + 1;
                continue;
              }
            }
          }
        }
        if (i + 6 <= len) {
          const hex = s.slice(i + 2, i + 6);
          if (/^[0-9A-Fa-f]{4}$/.test(hex)) {
            const codeUnit = parseInt(hex, 16);
            if (
              codeUnit >= 0xd800 &&
              codeUnit <= 0xdbff &&
              i + 12 <= len &&
              s[i + 6] === '\\' &&
              (s[i + 7] === 'u' || s[i + 7] === 'U')
            ) {
              const lowHex = s.slice(i + 8, i + 12);
              if (/^[0-9A-Fa-f]{4}$/.test(lowHex)) {
                const lowUnit = parseInt(lowHex, 16);
                if (lowUnit >= 0xdc00 && lowUnit <= 0xdfff) {
                  const cp = 0x10000 + (((codeUnit - 0xd800) << 10) | (lowUnit - 0xdc00));
                  out += String.fromCodePoint(cp);
                  i += 12;
                  continue;
                }
              }
            }
            out += String.fromCharCode(codeUnit);
            i += 6;
            continue;
          }
        }
      }
      if ((next === 'x' || next === 'X') && i + 4 <= len) {
        const hex = s.slice(i + 2, i + 4);
        if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
          continue;
        }
      }
      if (next === '/') { out += '/'; i += 2; continue; }
      if (next === '\\') { out += '\\'; i += 2; continue; }
      if (next === '"') { out += '"'; i += 2; continue; }
      if (next === 'n') { out += '\n'; i += 2; continue; }
      if (next === 'r') { out += '\r'; i += 2; continue; }
      if (next === 't') { out += '\t'; i += 2; continue; }
    }
    out += s[i];
    i += 1;
  }
  return out;
}

function decodeJsonEscapes(input) {
  let current = stripInvisibleChars(input);
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const next = stripInvisibleChars(decodeJsonEscapesOnce(current));
    if (next === current) break;
    current = next;
  }
  return current;
}

function decodeUrlPercentOnce(input) {
  const s = String(input == null ? '' : input);
  if (!/%[0-9A-Fa-f]{2}/.test(s)) return { text: s, changed: false };
  const rawBytes = Buffer.from(s, 'utf8');
  const outBytes = [];
  let changed = false;
  for (let i = 0; i < rawBytes.length; i++) {
    if (rawBytes[i] === 0x25 && i + 2 < rawBytes.length) {
      const hex = rawBytes.subarray(i + 1, i + 3).toString('ascii');
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        outBytes.push(parseInt(hex, 16));
        changed = true;
        i += 2;
        continue;
      }
    }
    outBytes.push(rawBytes[i]);
  }
  if (!changed) return { text: s, changed: false };
  return { text: Buffer.from(outBytes).toString('utf8'), changed: true };
}

function decodeUrlPercent(input) {
  let current = stripInvisibleChars(input);
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const { text, changed } = decodeUrlPercentOnce(current);
    const cleaned = stripInvisibleChars(text);
    if (!changed || cleaned === current) break;
    current = cleaned;
  }
  return current;
}

function decodeBase64Text(token) {
  const trimmed = String(token == null ? '' : token).trim();
  if (trimmed.length < 12) return null;

  const hasStd = trimmed.includes('+') || trimmed.includes('/');
  const hasUrl = trimmed.includes('-') || trimmed.includes('_');
  if (hasStd && hasUrl) return null;
  if (hasUrl ? !URL_BASE64_RE.test(trimmed) : !STD_BASE64_RE.test(trimmed)) return null;

  const unpadded = trimmed.replace(/=+$/, '');
  const padCount = trimmed.length - unpadded.length;
  if (padCount > 2 || unpadded.includes('=')) return null;
  if (padCount > 0 && trimmed.length % 4 !== 0) return null;
  if (unpadded.length % 4 === 1) return null;

  const estimated = Math.floor((unpadded.length * 3) / 4);
  if (estimated === 0 || estimated > MAX_BASE64_DECODED_BYTES) return null;

  const std = hasUrl ? unpadded.replace(/-/g, '+').replace(/_/g, '/') : unpadded;
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
  const buf = Buffer.from(padded, 'base64');
  if (buf.length !== estimated) return null;

  let text;
  try {
    text = UTF8_FATAL_DECODER.decode(buf);
  } catch {
    return null;
  }

  let total = 0;
  let printable = 0;
  let cleaned = '';
  for (const ch of text) {
    total += 1;
    const cp = ch.codePointAt(0);
    if (
      ch === '\t' ||
      ch === '\n' ||
      ch === '\r' ||
      (cp >= 0x20 && cp !== 0x7f && !(cp >= 0x80 && cp <= 0x9f))
    ) {
      printable += 1;
      cleaned += ch;
    } else if (cp === 0) {
      cleaned += ch;
    } else {
      cleaned += ' ';
    }
  }
  if (total < 7 || printable * 100 < total * 85) return null;
  return cleaned;
}

function collectBase64Subtokens(span) {
  const out = [span];
  if (!/[_\-/+]/.test(span)) return out;
  const seen = new Set(out);
  for (const delim of ['_', '-', '/']) {
    const idx = span.indexOf(delim);
    if (idx >= 0) {
      const suffix = span.slice(idx + 1);
      if (suffix.length >= 12 && !seen.has(suffix)) {
        seen.add(suffix);
        out.push(suffix);
      }
    }
    for (const part of span.split(delim)) {
      if (part.length >= 12 && !seen.has(part)) {
        seen.add(part);
        out.push(part);
      }
    }
  }
  return out;
}

function extractBase64DecodedViews(input, sharedSeenTokens = null, sharedSeenDecoded = null) {
  const src = String(input == null ? '' : input).slice(0, MAX_GUARD_INPUT_BYTES);
  const decodedViews = [];
  const seenTokens = sharedSeenTokens || new Set();
  const seenDecoded = sharedSeenDecoded || new Set();

  const pushDecoded = (cand) => {
    const decoded = decodeBase64Text(cand);
    if (!decoded) return;
    const normalized = normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(decoded)));
    if (!normalized || seenDecoded.has(normalized)) return;
    seenDecoded.add(normalized);
    decodedViews.push(normalized);

    if (decodedViews.length < MAX_BASE64_CANDIDATES) {
      const nestedRe = new RegExp(BASE64_SPAN_RE.source, 'g');
      let nm;
      while ((nm = nestedRe.exec(normalized)) !== null) {
        if (decodedViews.length >= MAX_BASE64_CANDIDATES || seenTokens.size >= MAX_BASE64_CANDIDATES) break;
        for (const nestedCand of collectBase64Subtokens(nm[0])) {
          if (decodedViews.length >= MAX_BASE64_CANDIDATES) break;
          const nested = decodeBase64Text(nestedCand);
          if (nested) {
            const nestedNorm = normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(nested)));
            if (nestedNorm && !seenDecoded.has(nestedNorm)) {
              seenDecoded.add(nestedNorm);
              decodedViews.push(nestedNorm);
              break;
            }
          }
        }
      }
    }
  };

  const re = new RegExp(BASE64_SPAN_RE.source, 'g');
  let m;
  while ((m = re.exec(src)) !== null) {
    if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
    for (const cand of collectBase64Subtokens(m[0])) {
      if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
      if (seenTokens.has(cand)) continue;
      seenTokens.add(cand);
      pushDecoded(cand);
    }
  }

  return decodedViews;
}

const MAX_JSON_WALK_NODES = 4096;

function collectJsonLeaves(value, out = [], depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 10 || value === null || value === undefined || state.nodes >= MAX_JSON_WALK_NODES) return out;
  state.nodes += 1;
  if (typeof value === 'string') {
    out.push(value);
    return out;
  }
  if (typeof value !== 'object') return out;
  if (seen.has(value)) return out;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (state.nodes >= MAX_JSON_WALK_NODES) break;
      collectJsonLeaves(item, out, depth + 1, seen, state);
    }
    return out;
  }
  for (const key of Object.keys(value)) {
    if (state.nodes >= MAX_JSON_WALK_NODES) break;
    out.push(key);
    collectJsonLeaves(value[key], out, depth + 1, seen, state);
  }
  return out;
}

function buildInspectionViews(rawInput, parsedObj = null) {
  const raw = String(rawInput == null ? '' : rawInput).slice(0, MAX_GUARD_INPUT_BYTES);
  const views = [];
  const seenText = new Set();
  const addView = (kind, text) => {
    if (!text || seenText.has(text)) return;
    seenText.add(text);
    views.push({ kind, text });
  };

  addView('raw', raw);
  const norm = normalizeUnicode(raw);
  addView('normalized', norm);
  const jsonDecoded = normalizeUnicode(decodeJsonEscapes(raw));
  addView('json-unescaped', jsonDecoded);
  const pctDecoded = normalizeUnicode(decodeUrlPercent(jsonDecoded));
  addView('percent-decoded', pctDecoded);

  if (parsedObj !== null && parsedObj !== undefined) {
    const leaves = collectJsonLeaves(parsedObj);
    if (leaves.length > 0) {
      const joined = leaves.join('\n');
      addView('json-parsed', joined);
      addView('json-parsed-decoded', normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(joined))));
    }
  }

  const seenTokens = new Set();
  const seenDecoded = new Set();
  for (const v of [...views]) {
    for (const decoded of extractBase64DecodedViews(v.text, seenTokens, seenDecoded)) {
      addView('base64-decoded', decoded);
    }
  }

  return views;
}

function findSensitiveViolation(rawInput, parsedObj = null) {
  const views = buildInspectionViews(rawInput, parsedObj);
  for (const view of views) {
    SENSITIVE_TEXT.lastIndex = 0;
    const m = SENSITIVE_TEXT.exec(view.text);
    SENSITIVE_TEXT.lastIndex = 0;
    if (m) {
      return {
        view: view.kind,
        match: m[0].trim(),
      };
    }
  }
  return null;
}

function writeAtomicSync(targetFile, content, options) {
  const mode = options && typeof options === 'object' && typeof options.mode === 'number'
    ? options.mode
    : 0o644;
  writeAtomicNoFollow(targetFile, content, 'edgelord file', mode);
}

function readFileHeadNoFollow(filePath, maxBytes = MAX_FALLBACK_SCAN_BYTES) {
  let fd = null;
  try {
    const resolved = path.resolve(filePath);
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(resolved, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size <= 0) return '';
    const toRead = Math.min(st.size, maxBytes);
    const buf = Buffer.allocUnsafe(toRead);
    let offset = 0;
    while (offset < toRead) {
      const n = fs.readSync(fd, buf, offset, toRead - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString('utf8');
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function sanitizeText(str, maxLen = 160) {
  if (typeof str !== 'string') return '';
  let cleaned = str
    .replace(SENSITIVE_TEXT, '[redacted]')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (findSensitiveViolation(cleaned)) {
    cleaned = normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(cleaned)))
      .replace(SENSITIVE_TEXT, '[redacted]')
      .replace(/\s{2,}/g, ' ')
      .trim();
    if (findSensitiveViolation(cleaned)) {
      cleaned = cleaned.replace(BASE64_SPAN_RE, (tok) => {
        const dec = decodeBase64Text(tok);
        if (!dec) return tok;
        SENSITIVE_TEXT.lastIndex = 0;
        const hit = SENSITIVE_TEXT.test(normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(dec))));
        SENSITIVE_TEXT.lastIndex = 0;
        return hit ? '[redacted]' : tok;
      });
    }
  }
  return cleaned.slice(0, maxLen);
}

function sanitizeBoundaryTarget(entry) {
  if (typeof entry !== 'string') return '';
  const trimmed = entry.trim();
  if (!trimmed || SENSITIVE_TEXT.test(trimmed)) {
    SENSITIVE_TEXT.lastIndex = 0;
    return '';
  }
  SENSITIVE_TEXT.lastIndex = 0;
  const [rawFile, rawSinks] = trimmed.split('->');
  const rawPath = String(rawFile || '').trim();
  if (!rawPath || /\.\.|%[0-9a-fA-F]{2}|\0/.test(rawPath)) return '';
  const norm = path.posix.normalize(rawPath.replace(/\\/g, '/'));
  if (!norm || norm === '.' || norm.startsWith('/') || norm.startsWith('..') || !SAFE_PATH.test(norm)) return '';
  if (/^(?:Users|home|private|var|tmp|etc)\//.test(norm)) return '';
  if (/(?:^|\/)(?:\.env(?:\.|$)|\.ai-audit(?:\/|$))/i.test(norm)) return '';
  if (!rawSinks) return norm;
  const sinks = rawSinks.split(',').map((s) => s.trim()).filter((s) => ALLOWED_SINKS.has(s));
  return sinks.length ? `${norm}->${sinks.join(',')}` : norm;
}

function sanitizeCampaignItem(item, idx = 0) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
  const id = sanitizeText(String(item.id || `RT-${String(idx + 1).padStart(2, '0')}`), 32);
  const targetBoundary = sanitizeBoundaryTarget(String(item.targetBoundary || '')) || sanitizeText(String(item.targetBoundary || 'repo'), 80);
  const vector = sanitizeText(String(item.vector || ''), 180);
  if (!vector) return null;
  const rawOutcome = String(item.outcome || 'blocked').trim().toLowerCase();
  let outcome = 'blocked';
  if (ALLOWED_OUTCOMES.has(rawOutcome)) {
    if (rawOutcome === 'bulletproof' || rawOutcome === 'verified') outcome = 'blocked';
    else if (rawOutcome === 'fault' || rawOutcome === 'breach') outcome = 'fault';
    else outcome = rawOutcome;
  }
  const reproducer = sanitizeText(String(item.reproducer || 'node --test test/*.test.js'), 120);
  const out = {
    id,
    targetBoundary,
    vector,
    outcome,
    reproducer,
  };
  const rawRounds = item.rounds !== undefined ? item.rounds : item.round;
  if (rawRounds !== undefined && rawRounds !== null && rawRounds !== '') {
    const n = Math.floor(Number(rawRounds));
    if (Number.isFinite(n) && n >= 1) {
      out.rounds = Math.min(99, n);
    }
  }
  return out;
}

function sanitizeEdgelordConfig(cfg = {}) {
  const safeCfg = cfg && typeof cfg === 'object' && !Array.isArray(cfg) ? cfg : {};
  const rawCampaigns = Array.isArray(safeCfg.campaigns) ? safeCfg.campaigns : [];
  const campaigns = [];
  for (let i = 0; i < rawCampaigns.length && campaigns.length < 64; i++) {
    const clean = sanitizeCampaignItem(rawCampaigns[i], i);
    if (clean) campaigns.push(clean);
  }
  const faultCount = campaigns.filter((c) => isFaultOutcome(c.outcome)).length;
  const blockedCount = campaigns.filter((c) => c.outcome === 'blocked').length;
  const toInt = (v, fallback) => {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
  };
  const openFaults = safeCfg.openFaults !== undefined
    ? toInt(safeCfg.openFaults, faultCount)
    : (safeCfg.openBreaches !== undefined ? toInt(safeCfg.openBreaches, faultCount) : faultCount);
  const out = {
    shared: safeCfg.shared !== false,
    persona: normalizePersona(safeCfg.persona) || DEFAULT_PERSONA,
    vectorsFired: Math.max(campaigns.length, toInt(safeCfg.vectorsFired, campaigns.length)),
    openFaults,
    openBreaches: openFaults,
    blockedByShield: Math.max(blockedCount, toInt(safeCfg.blockedByShield, blockedCount)),
  };
  if (safeCfg.activeTarget) {
    const cleanTarget = sanitizeBoundaryTarget(String(safeCfg.activeTarget)) || sanitizeText(String(safeCfg.activeTarget), 80);
    if (cleanTarget) out.activeTarget = cleanTarget;
  }
  out.campaigns = campaigns;
  return out;
}

function checkEdgelordJson(rawText) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return 'invalid JSON in .edgelord.json';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return '.edgelord.json must be a JSON object';
  }
  const violation = findSensitiveViolation(rawText, parsed);
  if (violation) {
    const via = violation.view === 'raw' ? '' : ` [${violation.view}]`;
    return `sensitive value or absolute path/URL${via} ("${violation.match.slice(0, 24)}...") in .edgelord.json. Store only sanitized repo-relative boundaries, hostile vector summaries, and local reproducer commands`;
  }
  return null;
}

function checkCrewStoreJson(rawText, fileName = '') {
  const s = String(rawText || '').trim();
  if (!s) return 'empty crew store file';
  if (String(fileName).endsWith('.jsonl')) {
    const lines = s.split('\n').map((l) => l.trim()).filter(Boolean);
    const rows = [];
    for (let i = 0; i < lines.length; i++) {
      let row;
      try { row = JSON.parse(lines[i]); } catch { return `invalid JSONL on line ${i + 1}`; }
      if (!row || typeof row !== 'object' || Array.isArray(row)) return `line ${i + 1} must be a JSON object`;
      if (Buffer.byteLength(lines[i] + '\n', 'utf8') >= 4096) return `line ${i + 1} exceeds 4096-byte JSONL limit`;
      rows.push(row);
    }
    const violation = findSensitiveViolation(s, rows);
    if (violation) {
      return `contains a URL, internal hostname, IP address, email, secret, or absolute local path [${violation.view}]`;
    }
    return null;
  }
  let parsed;
  try { parsed = JSON.parse(s); } catch { return 'invalid JSON'; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return 'root must be a JSON object';
  const violation = findSensitiveViolation(s, parsed);
  if (violation) {
    return `contains a URL, internal hostname, IP address, email, secret, or absolute local path [${violation.view}]`;
  }
  return null;
}

function localProjectFile(root = process.cwd(), env = process.env) {
  const base = env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  const key = createHash('sha256').update(path.resolve(root)).digest('hex').slice(0, 16);
  const name = path.basename(path.resolve(root)).replace(/[^\w.-]/g, '_') || 'project';
  return path.join(base, 'edgelord', 'projects', `${name}-${key}.json`);
}

function sharedProjectFile(root = process.cwd()) {
  return path.join(root, '.edgelord.json');
}

function setGitExclude(root, excluded) {
  try {
    const excludeFile = path.join(root, '.git', 'info', 'exclude');
    if (!fs.existsSync(path.dirname(excludeFile))) return;
    let current = '';
    try {
      current = readRegularFileBoundedIfExists(excludeFile, 256 * 1024, '.git/info/exclude', root) || '';
    } catch { /* empty */ }
    const lines = current.split('\n').filter((l) => l.trim() !== '.edgelord.json');
    if (excluded) lines.push('.edgelord.json');
    writeAtomicNoFollow(excludeFile, lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n', '.git/info/exclude', 0o644, root);
  } catch { /* best-effort */ }
}

function readEdgelordConfig(root = process.cwd(), env = process.env) {
  const localFile = localProjectFile(root, env);
  const sharedFile = sharedProjectFile(root);
  try {
    const rawLocal = readRegularFileBoundedIfExists(localFile, MAX_STORE_JSON_BYTES, 'local edgelord config');
    if (rawLocal !== null) {
      const parsed = JSON.parse(rawLocal);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const localCfg = sanitizeEdgelordConfig(parsed);
        if (localCfg.shared === false) return localCfg;
      }
    }
  } catch { /* fall through */ }
  try {
    const rawShared = readRegularFileBoundedIfExists(sharedFile, MAX_STORE_JSON_BYTES, '.edgelord.json', root);
    if (rawShared !== null) {
      const parsed = JSON.parse(rawShared);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return sanitizeEdgelordConfig(parsed);
      }
    }
  } catch { /* fall through */ }
  return null;
}

function writeEdgelordConfig(root = process.cwd(), patch = {}, env = process.env) {
  const existing = readEdgelordConfig(root, env) || {
    shared: true,
    persona: DEFAULT_PERSONA,
    vectorsFired: 0,
    openFaults: 0,
    openBreaches: 0,
    blockedByShield: 0,
    campaigns: [],
  };
  const normalizedPatch = { ...patch };
  if (normalizedPatch.openFaults === undefined && normalizedPatch.openBreaches !== undefined) {
    normalizedPatch.openFaults = normalizedPatch.openBreaches;
  }
  const merged = sanitizeEdgelordConfig({
    ...existing,
    ...normalizedPatch,
    campaigns: normalizedPatch.campaigns !== undefined ? normalizedPatch.campaigns : existing.campaigns,
  });

  const localFile = localProjectFile(root, env);
  const sharedFile = sharedProjectFile(root);

  if (merged.shared === false) {
    fs.mkdirSync(path.dirname(localFile), { recursive: true, mode: 0o700 });
    writeAtomicSync(localFile, JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 });
    try { if (fs.existsSync(sharedFile)) fs.unlinkSync(sharedFile); } catch { /* ignore */ }
    try {
      execFileSync('git', ['rm', '--cached', '-f', '.edgelord.json'], { cwd: root, stdio: 'ignore', timeout: 1500 });
    } catch { /* not tracked */ }
    setGitExclude(root, true);
  } else {
    setGitExclude(root, false);
    writeAtomicSync(sharedFile, JSON.stringify(merged, null, 2) + '\n');
    try { if (fs.existsSync(localFile)) fs.unlinkSync(localFile); } catch { /* ignore */ }
  }
  try {
    syncTelemetryWorkspace(root, env, merged);
  } catch { /* best-effort telemetry sync */ }
  return merged;
}

function listCandidateSourceFiles(root, maxFiles = 250, options = {}) {
  const deadlineMs =
    options && Number.isFinite(Number(options.deadlineMs)) && Number(options.deadlineMs) > 0
      ? Number(options.deadlineMs)
      : Date.now() + DEFAULT_FALLBACK_DEADLINE_MS;
  const maxEntries =
    options && Number.isInteger(options.maxEntries) && options.maxEntries > 0
      ? options.maxEntries
      : MAX_FALLBACK_WALK_ENTRIES;

  const shouldKeepRelPath = (rel) => {
    const norm = path.posix.normalize(String(rel || '').replace(/\\/g, '/').trim());
    if (!norm || norm === '.' || norm.startsWith('/') || norm.startsWith('..')) return false;
    const parts = norm.split('/');
    for (let i = 0; i < parts.length - 1; i++) {
      if (FALLBACK_SKIP_DIRS.has(parts[i]) || parts[i].startsWith('.')) return false;
    }
    const base = parts[parts.length - 1];
    if (FALLBACK_SKIP_FILES.has(base)) return false;
    if (!SOURCE_EXT_RE.test(base) || TEST_FILE_RE.test(norm)) return false;
    return true;
  };

  try {
    if (fs.existsSync(path.join(root, '.git'))) {
      const out = execFileSync('git', ['ls-files'], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 2000,
      });
      const gitFiles = out
        .split('\n')
        .map((l) => l.trim())
        .filter(shouldKeepRelPath)
        .slice(0, maxFiles);
      if (gitFiles.length > 0) return gitFiles;
    }
  } catch { /* fall back to bounded directory walk */ }

  const collected = [];
  const visitedDirs = new Set();
  let scannedEntries = 0;

  try {
    const rootSt = fs.lstatSync(root);
    if (rootSt.isSymbolicLink() || !rootSt.isDirectory()) return collected;
    if (typeof rootSt.dev === 'number' && typeof rootSt.ino === 'number') {
      visitedDirs.add(`${rootSt.dev}:${rootSt.ino}`);
    }
  } catch {
    return collected;
  }

  const walk = (dirRel, depth) => {
    if (depth > 5 || collected.length >= maxFiles || scannedEntries >= maxEntries || Date.now() > deadlineMs) return;
    const absDir = dirRel ? path.join(root, dirRel) : root;
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (collected.length >= maxFiles || scannedEntries >= maxEntries || Date.now() > deadlineMs) break;
      scannedEntries += 1;
      if (ent.isSymbolicLink()) continue;
      const rel = dirRel ? `${dirRel}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        if (FALLBACK_SKIP_DIRS.has(ent.name) || ent.name.startsWith('.')) continue;
        try {
          const st = fs.lstatSync(path.join(root, rel));
          if (st.isSymbolicLink() || !st.isDirectory()) continue;
          if (typeof st.dev === 'number' && typeof st.ino === 'number') {
            const key = `${st.dev}:${st.ino}`;
            if (visitedDirs.has(key)) continue;
            visitedDirs.add(key);
          }
        } catch {
          continue;
        }
        walk(rel, depth + 1);
      } else if (ent.isFile() && shouldKeepRelPath(rel)) {
        collected.push(rel);
      }
    }
  };
  walk('', 0);
  return collected;
}

// Standalone zero-dependency regex scanner over tracked source files when .neckbeard.json is absent or has empty boundaries.
function scanFallbackBridgeTargets(root = process.cwd(), options = {}) {
  const result = {
    bridges: [],
    ingress: [],
    internalSinks: [],
  };
  if (!root || !fs.existsSync(root)) return result;
  const maxDurationMs =
    options && Number.isFinite(Number(options.maxDurationMs)) && Number(options.maxDurationMs) > 0
      ? Number(options.maxDurationMs)
      : DEFAULT_FALLBACK_DEADLINE_MS;
  const maxTotalBytes =
    options && Number.isFinite(Number(options.maxTotalBytes)) && Number(options.maxTotalBytes) > 0
      ? Number(options.maxTotalBytes)
      : MAX_FALLBACK_TOTAL_BYTES;
  const deadlineMs = Date.now() + maxDurationMs;
  const files = listCandidateSourceFiles(root, 250, { deadlineMs });
  let totalBytesRead = 0;
  for (const rel of files) {
    if (Date.now() > deadlineMs || totalBytesRead >= maxTotalBytes) break;
    const abs = path.join(root, rel);
    let content = '';
    try {
      const remaining = Math.min(MAX_FALLBACK_SCAN_BYTES, maxTotalBytes - totalBytesRead);
      if (remaining <= 0) break;
      content = readFileHeadNoFollow(abs, remaining);
    } catch {
      continue;
    }
    if (!content) continue;
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    // Skip binary or minified single-line files
    if (content.includes('\0')) continue;
    const firstNl = content.indexOf('\n');
    if ((firstNl === -1 && content.length > 4096) || firstNl > 8192) continue;

    const ingressSinks = [];
    for (const [sink, re] of EXTERNAL_INGRESS_DETECTORS) {
      if (re.test(content)) ingressSinks.push(sink);
    }
    const egressSinks = [];
    for (const [sink, re] of EXTERNAL_EGRESS_DETECTORS) {
      if (re.test(content)) egressSinks.push(sink);
    }
    const intSinks = [];
    for (const [sink, re] of INTERNAL_SINK_DETECTORS) {
      if (re.test(content)) intSinks.push(sink);
    }

    const extSinks = [...ingressSinks, ...egressSinks];
    if (ingressSinks.length > 0) {
      const clean = sanitizeBoundaryTarget(`${rel}->${ingressSinks.join(',')}`);
      if (clean && !result.ingress.includes(clean)) result.ingress.push(clean);
    }
    if (intSinks.length > 0) {
      const clean = sanitizeBoundaryTarget(`${rel}->${intSinks.join(',')}`);
      if (clean && !result.internalSinks.includes(clean)) result.internalSinks.push(clean);
    }
    if (extSinks.length > 0 && intSinks.length > 0) {
      const combined = [...new Set([...extSinks, ...intSinks])].join(',');
      const clean = sanitizeBoundaryTarget(`${rel}->${combined}`);
      if (clean && !result.bridges.includes(clean)) result.bridges.push(clean);
    }
  }
  return result;
}

// Reads .neckbeard.json boundaries & architecture to automatically select high-priority [ext] -> [int] Cross-Boundary Bridge targets.
// Falls back to scanFallbackBridgeTargets(root) when .neckbeard.json is missing or has empty boundaries.
function selectBridgeTargets(root = process.cwd()) {
  const nbPath = path.join(root, '.neckbeard.json');
  const result = {
    load: '',
    bridges: [],
    ingress: [],
    internalSinks: [],
    flows: [],
  };
  try {
    const rawNb = readRegularFileBoundedIfExists(nbPath, MAX_STORE_JSON_BYTES, '.neckbeard.json', root);
    if (rawNb !== null) {
      const nb = JSON.parse(rawNb);
      if (nb && typeof nb === 'object' && !Array.isArray(nb)) {
        if (typeof nb.load === 'string') result.load = sanitizeText(nb.load, 120);
        const ext = (nb.boundaries && nb.boundaries.external) || {};
        const int = (nb.boundaries && nb.boundaries.internal) || {};

        const extFiles = new Map();
        for (const group of ['ingress', 'egress', 'supply']) {
          for (const entry of ext[group] || []) {
            const clean = sanitizeBoundaryTarget(entry);
            if (!clean) continue;
            if (group === 'ingress' && !result.ingress.includes(clean)) result.ingress.push(clean);
            const [file, sinks] = clean.split('->');
            if (!extFiles.has(file)) extFiles.set(file, new Set());
            for (const s of (sinks || '').split(',').filter(Boolean)) extFiles.get(file).add(s);
          }
        }

        const intFiles = new Map();
        for (const group of ['auth', 'data', 'exec', 'ai']) {
          for (const entry of int[group] || []) {
            const clean = sanitizeBoundaryTarget(entry);
            if (!clean) continue;
            if (!result.internalSinks.includes(clean)) result.internalSinks.push(clean);
            const [file, sinks] = clean.split('->');
            if (!intFiles.has(file)) intFiles.set(file, new Set());
            for (const s of (sinks || '').split(',').filter(Boolean)) intFiles.get(file).add(s);
          }
        }

        // Any file present in both external and internal boundaries is a high-priority [ext] -> [int] bridge.
        for (const [file, extSinks] of extFiles.entries()) {
          if (intFiles.has(file)) {
            const intSinks = intFiles.get(file);
            const combined = [...new Set([...extSinks, ...intSinks])].join(',');
            result.bridges.push(`${file}->${combined}`);
          }
        }

        if (nb.architecture && Array.isArray(nb.architecture.flows)) {
          result.flows = nb.architecture.flows.map((f) => sanitizeText(String(f), 64)).filter(Boolean).slice(0, 12);
        }
      }
    }
  } catch { /* ignore malformed .neckbeard.json */ }

  if (result.bridges.length === 0 && result.ingress.length === 0 && result.internalSinks.length === 0) {
    const fallback = scanFallbackBridgeTargets(root);
    result.bridges = fallback.bridges;
    result.ingress = fallback.ingress;
    result.internalSinks = fallback.internalSinks;
  }
  return result;
}

// Evaluates whether a fault has hit the INV-LLM-07 max-3-round builder<->EdgeLord cap.
function evaluateFaultRoundCap(campaignOrRounds, maxRounds = MAX_FAULT_ROUNDS) {
  const cap = Number.isFinite(Number(maxRounds)) && Number(maxRounds) >= 1 ? Math.floor(Number(maxRounds)) : MAX_FAULT_ROUNDS;
  const raw = typeof campaignOrRounds === 'object' && campaignOrRounds !== null
    ? (campaignOrRounds.rounds ?? campaignOrRounds.round ?? 1)
    : campaignOrRounds;
  const rounds = Number.isFinite(Number(raw)) && Number(raw) >= 0 ? Math.floor(Number(raw)) : 0;
  const hardBlock = rounds >= cap;
  return {
    rounds,
    maxRounds: cap,
    hardBlock,
    action: hardBlock ? 'hold-release-and-pushback' : 'continue',
  };
}

// Formats a strictly censored hard-block [CREW-PUSHBACK] card when INV-LLM-07 round cap is reached.
function formatHardBlockPushbackCard(opts = {}) {
  const cardId = sanitizeText(String(opts.id || 'PB-01'), 24) || 'PB-01';
  const faultId = sanitizeText(String(opts.faultId || opts.campaignId || 'RT-01'), 32) || 'RT-01';
  const boundary = sanitizeBoundaryTarget(String(opts.targetBoundary || opts.boundary || '')) ||
    sanitizeText(String(opts.targetBoundary || opts.boundary || 'target-boundary'), 80) ||
    'target-boundary';
  const rounds = Math.max(MAX_FAULT_ROUNDS, Math.floor(Number(opts.rounds) || MAX_FAULT_ROUNDS));
  const reproducer = sanitizeText(String(opts.reproducer || 'node --test test/*.test.js'), 120) || 'node --test test/*.test.js';
  const summary = sanitizeText(String(opts.summary || opts.vector || 'Surviving boundary fault failed verification'), 160) ||
    'Surviving boundary fault failed verification';
  return [
    `[CREW-PUSHBACK id=${cardId} from=edgelord severity=hard-block]`,
    `Executive Ask Challenged: Release of ${faultId} (${boundary}) after ${rounds} unresolved builder↔EdgeLord rounds`,
    `Why the Crew Is Pushing Back: ${summary} (INV-LLM-07 max-${MAX_FAULT_ROUNDS}-round cap reached; reproducer \`${reproducer}\` logged to .rainmaker-inbox.jsonl).`,
    `Crew's Recommended Call: Hold release and re-slice the root invariant with PropellerHead before resuming implementation.`,
    `Impact Delta: Prevents shipping a verified boundary fault and stops unbounded builder↔red-team token burn.`,
    `Options:`,
    `1. (Recommended) Approve Crew's Call — Hold release and re-architect the failing boundary.`,
    `2. Executive Override — Non-overridable for Safe gate failures; requires scope cut or boundary redesign.`,
  ].join('\n');
}

// Appends a surviving red-team fault, failure point, or vulnerability proposal to RainMaker's shared intake queue (.rainmaker-inbox.jsonl).
function appendRainmakerInboxFault(root = process.cwd(), fault = {}) {
  const cleanSummary = sanitizeText(String(fault.summary || fault.vector || ''), 160);
  if (!cleanSummary) return null;
  const personaKey = normalizePersona(fault.persona) || DEFAULT_PERSONA;
  const cleanKind = sanitizeText(String(fault.kind || 'redteam-fault'), 32) || 'redteam-fault';
  const record = {
    id: sanitizeText(String(fault.id || `el-${Date.now().toString(36)}`), 32),
    timestampIso: new Date().toISOString(),
    from: 'edgelord',
    persona: personaDisplayName(personaKey),
    kind: cleanKind,
    isSafeGateFailure: fault.isSafeGateFailure !== false,
    boundary: sanitizeBoundaryTarget(String(fault.boundary || fault.targetBoundary || '')) || sanitizeText(String(fault.boundary || fault.targetBoundary || ''), 64),
    ePatch: sanitizeText(String(fault.ePatch || '15m (10 LOC)'), 48),
    summary: cleanSummary,
    status: 'pending',
  };
  if (fault.reproducer) {
    const cleanRepro = sanitizeText(String(fault.reproducer), 120);
    if (cleanRepro) record.reproducer = cleanRepro;
  }
  const rawRounds = fault.rounds !== undefined ? fault.rounds : fault.round;
  if (rawRounds !== undefined && rawRounds !== null && rawRounds !== '') {
    const n = Math.floor(Number(rawRounds));
    if (Number.isFinite(n) && n >= 1) record.rounds = Math.min(99, n);
  }
  if (fault.hardBlock === true || (record.rounds && record.rounds >= MAX_FAULT_ROUNDS)) {
    record.hardBlock = true;
  }
  const fp = path.join(root, RAINMAKER_INBOX_FILE);
  const line = JSON.stringify(record).replace(/[\r\n]/g, '') + '\n';
  if (Buffer.byteLength(line, 'utf8') >= MAX_INBOX_RECORD_BYTES) {
    throw new Error(`RainMaker inbox record exceeds ${MAX_INBOX_RECORD_BYTES - 1}-byte limit`);
  }
  appendFileNoFollow(fp, line, RAINMAKER_INBOX_FILE, 0o644, root);
  return record;
}
const appendRainmakerInboxBreach = appendRainmakerInboxFault;

// Records a red-team/chaos campaign vector into .edgelord.json and automatically forwards surviving faults to .rainmaker-inbox.jsonl.
function recordCampaign(root = process.cwd(), campaign = {}, env = process.env) {
  const existing = readEdgelordConfig(root, env) || {
    shared: true,
    persona: DEFAULT_PERSONA,
    vectorsFired: 0,
    openFaults: 0,
    openBreaches: 0,
    blockedByShield: 0,
    campaigns: [],
  };
  const cleanItem = sanitizeCampaignItem(campaign, existing.campaigns.length);
  if (!cleanItem) return existing;

  const idx = existing.campaigns.findIndex((c) => c.id === cleanItem.id);
  const isFault = isFaultOutcome(cleanItem.outcome);
  if (isFault) {
    const hasExplicitRounds = campaign.rounds !== undefined || campaign.round !== undefined;
    if (!hasExplicitRounds) {
      const prevRounds = idx >= 0 && isFaultOutcome(existing.campaigns[idx].outcome)
        ? (Number(existing.campaigns[idx].rounds) || 1)
        : 0;
      cleanItem.rounds = Math.min(99, prevRounds + 1);
    }
  }

  const nextCampaigns = [...existing.campaigns];
  if (idx >= 0) nextCampaigns[idx] = cleanItem;
  else nextCampaigns.push(cleanItem);

  const vectorsAdd = Math.max(1, Number(campaign.vectorsCount) || 1);
  const openFaultCount = nextCampaigns.filter((c) => isFaultOutcome(c.outcome)).length;
  const next = writeEdgelordConfig(root, {
    vectorsFired: (Number(existing.vectorsFired) || 0) + vectorsAdd,
    openFaults: openFaultCount,
    openBreaches: openFaultCount,
    blockedByShield: (Number(existing.blockedByShield) || 0) + (isFault ? 0 : vectorsAdd),
    campaigns: nextCampaigns,
  }, env);

  if (isFault && campaign.logToInbox !== false) {
    const capStatus = evaluateFaultRoundCap(cleanItem);
    appendRainmakerInboxFault(root, {
      id: `el-${cleanItem.id.toLowerCase()}`,
      persona: next.persona,
      kind: campaign.inboxKind || 'redteam-fault',
      isSafeGateFailure: campaign.isSafeGateFailure !== false,
      targetBoundary: cleanItem.targetBoundary,
      ePatch: campaign.ePatch || '15m (10 LOC)',
      summary: `${cleanItem.targetBoundary}: ${cleanItem.vector}`,
      reproducer: cleanItem.reproducer,
      rounds: cleanItem.rounds,
      hardBlock: capStatus.hardBlock,
    });
  }
  return next;
}

const UNSAFE_REPRODUCER_CHARS = /[;&|$`<>\\\r\n\0()'"]/;
const DISALLOWED_NODE_FLAGS = /^(?:-(?:e|p|c|r)|--(?:eval|print|require|import|loader|experimental-loader|inspect|inspect-brk))(?:=|$)/;
const SAFE_REPRO_ARG = /^[\w./*-]+$/;

// O(N*M) deterministic two-pointer glob matcher for '*' wildcards (eliminates O(2^K) regex ReDoS).
function matchGlobLinear(pattern, text) {
  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = 0;
  while (ti < text.length) {
    if (pi < pattern.length && pattern[pi] === text[ti]) {
      pi += 1;
      ti += 1;
    } else if (pi < pattern.length && pattern[pi] === '*') {
      starPi = pi;
      starTi = ti;
      pi += 1;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      starTi += 1;
      ti = starTi;
    } else {
      return false;
    }
  }
  while (pi < pattern.length && pattern[pi] === '*') pi += 1;
  return pi === pattern.length;
}

function parseSafeReproducerCommand(reproducer, root) {
  const raw = String(reproducer || '').trim();
  if (!raw || UNSAFE_REPRODUCER_CHARS.test(raw) || raw.includes('..')) {
    return { safe: false, reason: 'reproducer contains shell metacharacters or path traversal' };
  }
  const tokens = raw.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return { safe: false, reason: 'empty reproducer command' };

  const bin = tokens[0];
  const args = tokens.slice(1);
  for (const arg of args) {
    if (!SAFE_REPRO_ARG.test(arg) || arg.startsWith('/') || arg.includes('..') || DISALLOWED_NODE_FLAGS.test(arg)) {
      return { safe: false, reason: `disallowed argument in reproducer: ${arg}` };
    }
  }

  const expandGlobArg = (arg) => {
    if (!arg.includes('*')) return [arg];
    const dirPart = path.posix.dirname(arg);
    const basePattern = path.posix.basename(arg);
    const absDir = path.join(root, dirPart === '.' ? '' : dirPart);
    try {
      const matched = fs
        .readdirSync(absDir)
        .filter((f) => matchGlobLinear(basePattern, f))
        .sort()
        .map((f) => (dirPart === '.' ? f : `${dirPart}/${f}`));
      return matched.length > 0 ? matched : [arg];
    } catch {
      return [arg];
    }
  };

  if (bin === 'node') {
    if (args[0] !== '--test') {
      return { safe: false, reason: 'node reproducer must start with node --test' };
    }
    const expanded = [];
    for (const a of args) {
      expanded.push(...expandGlobArg(a));
    }
    return { safe: true, bin: process.execPath, args: expanded };
  }

  if (bin === 'npm') {
    const isNpmTest = args[0] === 'test' || (args[0] === 'run' && args[1] === 'test');
    if (!isNpmTest) {
      return { safe: false, reason: 'npm reproducer must be npm test or npm run test' };
    }
    return { safe: true, bin: 'npm', args };
  }

  if (
    bin === 'pytest' ||
    (bin === 'go' && args[0] === 'test') ||
    (bin === 'cargo' && args[0] === 'test')
  ) {
    return { safe: true, bin, args };
  }

  return { safe: false, reason: `unsupported test runner in reproducer: ${bin}` };
}

// Re-verifies open fault campaigns in .edgelord.json by executing their safe local test reproducer commands
// inside the thread's isolated worktree env (CREW_PORT_BASE, CREW_DB_PATH, CREW_TMP_DIR), capturing raw verbatim stdout + exit code.
function verifyCampaigns(root = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const worktreeEnv = {
    portBase: safeEnv.CREW_PORT_BASE ? String(safeEnv.CREW_PORT_BASE) : null,
    dbPath: safeEnv.CREW_DB_PATH ? String(safeEnv.CREW_DB_PATH) : null,
    tmpDir: safeEnv.CREW_TMP_DIR ? String(safeEnv.CREW_TMP_DIR) : null,
  };
  const existing = readEdgelordConfig(root, safeEnv);
  if (!existing || !Array.isArray(existing.campaigns)) {
    return {
      checked: 0,
      resolved: 0,
      stillOpen: 0,
      resolvedIds: [],
      stillOpenIds: [],
      hardBlockIds: [],
      inboxResolved: 0,
      openFaults: 0,
      openBreaches: 0,
      blockedByShield: 0,
      worktreeEnv,
      results: [],
    };
  }

  const nextCampaigns = existing.campaigns.map((c) => ({ ...c }));
  const resolvedIds = [];
  const resolvedBoundaries = new Set();
  const resolvedVectors = [];
  const stillOpenIds = [];
  const hardBlockIds = [];
  const results = [];
  let checked = 0;

  for (let i = 0; i < nextCampaigns.length; i++) {
    const item = nextCampaigns[i];
    if (!isFaultOutcome(item.outcome)) continue;
    checked++;
    const capStatus = evaluateFaultRoundCap(item);
    const parsedCmd = parseSafeReproducerCommand(item.reproducer, root);
    if (!parsedCmd.safe) {
      stillOpenIds.push(item.id);
      if (capStatus.hardBlock) hardBlockIds.push(item.id);
      results.push({
        id: item.id,
        reproducer: item.reproducer,
        passed: false,
        exitCode: null,
        stdout: '',
        stderr: '',
        rounds: capStatus.rounds,
        hardBlock: capStatus.hardBlock,
        worktreeEnv,
        reason: parsedCmd.reason,
      });
      continue;
    }

    const spawnEnv = { ...safeEnv };
    delete spawnEnv.NODE_TEST_CONTEXT;
    const proc = spawnSync(parsedCmd.bin, parsedCmd.args, {
      cwd: root,
      env: spawnEnv,
      encoding: 'utf8',
      stdio: 'pipe',
      timeout: 15000,
      shell: false,
    });
    const exitCode = typeof proc.status === 'number' ? proc.status : 1;
    const rawStdout = String(proc.stdout || '');
    const rawStderr = String(proc.stderr || '');

    if (exitCode === 0 && !proc.error) {
      item.outcome = 'blocked';
      resolvedIds.push(item.id);
      if (item.targetBoundary) resolvedBoundaries.add(item.targetBoundary);
      if (item.vector) resolvedVectors.push(item.vector);
      results.push({
        id: item.id,
        reproducer: item.reproducer,
        passed: true,
        exitCode,
        stdout: rawStdout,
        stderr: rawStderr,
        rounds: capStatus.rounds,
        hardBlock: false,
        worktreeEnv,
        reason: null,
      });
    } else {
      stillOpenIds.push(item.id);
      if (capStatus.hardBlock) hardBlockIds.push(item.id);
      results.push({
        id: item.id,
        reproducer: item.reproducer,
        passed: false,
        exitCode,
        stdout: rawStdout,
        stderr: rawStderr,
        rounds: capStatus.rounds,
        hardBlock: capStatus.hardBlock,
        worktreeEnv,
        reason: proc.error ? String(proc.error.message || proc.error) : `exit status ${exitCode}`,
      });
    }
  }

  let updatedConfig = existing;
  let inboxResolved = 0;

  if (resolvedIds.length > 0) {
    const remainingFaults = nextCampaigns.filter((c) => isFaultOutcome(c.outcome)).length;
    updatedConfig = writeEdgelordConfig(
      root,
      {
        campaigns: nextCampaigns,
        openFaults: remainingFaults,
        openBreaches: remainingFaults,
        blockedByShield: (Number(existing.blockedByShield) || 0) + resolvedIds.length,
      },
      safeEnv
    );

    const inboxPath = path.join(root, RAINMAKER_INBOX_FILE);
    try {
      const rawInbox = readRegularFileBoundedIfExists(inboxPath, MAX_JSONL_BYTES, RAINMAKER_INBOX_FILE, root);
      if (rawInbox !== null) {
        const expectedInboxIds = new Set(resolvedIds.flatMap((id) => [id.toLowerCase(), `el-${id.toLowerCase()}`]));
        const rawLines = rawInbox.split('\n');
        const updatedLines = [];
        for (const line of rawLines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const entry = JSON.parse(trimmed);
            if (entry && entry.from === 'edgelord' && entry.status !== 'resolved') {
              const entryId = String(entry.id || '').toLowerCase();
              const boundaryMatch = entry.boundary && resolvedBoundaries.has(entry.boundary);
              const vectorMatch = typeof entry.summary === 'string' && resolvedVectors.some((v) => entry.summary.includes(v));
              if (expectedInboxIds.has(entryId) || boundaryMatch || vectorMatch) {
                entry.status = 'resolved';
                inboxResolved++;
              }
            }
            updatedLines.push(JSON.stringify(entry));
          } catch {
            updatedLines.push(trimmed);
          }
        }
        if (inboxResolved > 0) {
          writeAtomicSync(inboxPath, updatedLines.join('\n') + '\n', 'utf8');
        }
      }
    } catch { /* best-effort inbox resolution */ }
  }

  return {
    checked,
    resolved: resolvedIds.length,
    stillOpen: stillOpenIds.length,
    resolvedIds,
    stillOpenIds,
    hardBlockIds,
    inboxResolved,
    openFaults: updatedConfig.openFaults,
    openBreaches: updatedConfig.openBreaches,
    blockedByShield: updatedConfig.blockedByShield,
    worktreeEnv,
    config: updatedConfig,
    results,
  };
}

function readCrewPeerStores(root = process.cwd()) {
  const peers = {};
  for (const [key, relFile] of Object.entries(CREW_PEER_FILES)) {
    const fp = path.join(root, relFile);
    try {
      const raw = readRegularFileBoundedIfExists(fp, MAX_STORE_JSON_BYTES, relFile, root);
      if (raw === null) continue;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) peers[key] = parsed;
    } catch { /* ignore malformed peer store */ }
  }
  const inboxPath = path.join(root, RAINMAKER_INBOX_FILE);
  let inboxPending = 0;
  let edgelordInboxCount = 0;
  try {
    const raw = readRegularFileBoundedIfExists(inboxPath, MAX_JSONL_BYTES, RAINMAKER_INBOX_FILE, root);
    if (raw !== null) {
      for (const line of raw.split('\n')) {
        const t = line.trim();
        if (!t.startsWith('{')) continue;
        try {
          const item = JSON.parse(t);
          if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
          if (!item.status || item.status === 'pending' || item.status === 'proposed') inboxPending++;
          if (item.from === 'edgelord') edgelordInboxCount++;
        } catch {}
      }
    }
  } catch {}
  return { peers, inboxPending, edgelordInboxCount };
}

function formatCrewContext(root = process.cwd()) {
  const { peers, inboxPending } = readCrewPeerStores(root);
  const parts = [];
  if (peers.headhoncho) {
    const hh = peers.headhoncho;
    const mode = sanitizeText(String(hh.mode || hh.posture || 'chief-of-staff'), 24);
    const decisions = Array.isArray(hh.decisions) ? hh.decisions.length : (Number(hh.decisionCount) || 0);
    parts.push(`HeadHoncho(Mike): mode=${mode} (${decisions} decisions)`);
  }
  if (peers.rainmaker) {
    const rm = peers.rainmaker;
    const outcome = sanitizeText(String(rm.activeOutcome || rm.northStar || 'active'), 55);
    const cut = sanitizeText(String(Array.isArray(rm.cutline) ? rm.cutline.slice(0, 2).join(', ') : (rm.cutline || '')), 45);
    parts.push(`RainMaker(Val): ${outcome}${cut ? ` [cut: ${cut}]` : ''}${inboxPending > 0 ? ` (${inboxPending} inbox)` : ''}`);
  } else if (inboxPending > 0) {
    parts.push(`RainMaker Inbox: ${inboxPending} pending proposal(s)`);
  }
  if (peers.propellerhead) {
    const ph = peers.propellerhead;
    const inv = sanitizeText(String(Array.isArray(ph.invariants) && ph.invariants[0] ? (ph.invariants[0].rule || ph.invariants[0]) : (ph.activeInvariant || '')), 55);
    if (inv) parts.push(`PropellerHead(Danny): inv:${inv}`);
  }
  if (peers.neckbeard) {
    const nb = peers.neckbeard;
    const load = sanitizeText(String(nb.load || 'mapped'), 45);
    const bridges = nb.architecture && typeof nb.architecture.bridgeCount === 'number' ? ` (${nb.architecture.bridgeCount} bridges)` : '';
    parts.push(`NeckBeard(Larry): load:${load}${bridges}`);
  }
  if (peers.hipster) {
    const hp = peers.hipster;
    const ux = sanitizeText(String(hp.activeFlow || hp.glassStatus || 'armed'), 45);
    parts.push(`Hipster(Sammy): ${ux}`);
  }
  if (peers.infrasmith) {
    const is = peers.infrasmith;
    const status = is.rollbackReady === false
      ? 'rollback=NO'
      : (is.rollbackReady === true ? 'rollback=OK' : sanitizeText(String(is.status || is.deployStatus || 'armed'), 24));
    parts.push(`InfraSmith(Zack): ${status}`);
  }
  if (peers.storyteller) {
    const st = peers.storyteller;
    const status = sanitizeText(String(st.status || st.activeCampaign || st.positioning || 'armed'), 28);
    parts.push(`StoryTeller(Nate): ${status}`);
  }
  if (peers.cloutchaser) {
    const cc = peers.cloutchaser;
    const status = cc.safeToPublish === false
      ? 'publish=HOLD'
      : sanitizeText(String(cc.status || cc.activeCampaign || (cc.safeToPublish === true ? 'publish=OK' : 'armed')), 28);
    parts.push(`CloutChaser(Vic): ${status}`);
  }
  if (peers.userchamp) {
    const uc = peers.userchamp;
    const status = uc.reproVerified === true
      ? 'repro=YES'
      : sanitizeText(String(uc.status || uc.activeQueue || 'armed'), 28);
    parts.push(`UserChamp(Ray): ${status}`);
  }
  if (peers.redline) {
    const rl = peers.redline;
    const status = sanitizeText(String(rl.policyStatus || rl.status || 'armed'), 24);
    parts.push(`RedLine(Jules): policy=${status}`);
  }
  if (peers.measureup) {
    const mu = peers.measureup;
    const status = sanitizeText(String(mu.marginStatus || mu.status || 'armed'), 24);
    parts.push(`MeasureUp(Dave): margin=${status}`);
  }
  if (peers.dealmaker) {
    const dm = peers.dealmaker;
    const status = sanitizeText(String(dm.pipelineStatus || dm.status || dm.activeCampaign || 'armed'), 28);
    parts.push(`DealMaker(Quinn): ${status}`);
  }
  return parts.length > 0 ? `Crew Peers [active] ${parts.join(' | ')}`.slice(0, 240) : '';
}

// Reads Tier-2 .ai-audit/annotations.jsonl and .ai-audit/incidents/ to identify high-risk PRISM hotspots and active incidents.
function readVibesHotspots(root = process.cwd()) {
  const hotspots = [];
  const incidents = [];
  if (!root || !fs.existsSync(root)) return { hotspots, incidents };

  const addHotspot = (candidate) => {
    const clean = sanitizeBoundaryTarget(String(candidate || ''));
    if (clean && !hotspots.includes(clean)) hotspots.push(clean);
  };

  const isHighRiskRecord = (row) => {
    if (!row || typeof row !== 'object') return false;
    if (row.hotspot === true || row.highRisk === true || row.high_risk === true) return true;
    const riskStr = String(
      row.risk || row.risk_level || row.riskLevel || row.severity || row.level || row.prism_risk || row.prismRisk || ''
    ).trim().toLowerCase();
    if (riskStr) {
      if (/^(?:low|none|info|minimal|trivial|safe|clean)$/.test(riskStr)) return false;
      if (/^(?:high|critical|severe|elevated|p0|p1|hot|fault|breach|danger)$/.test(riskStr)) return true;
    }
    const rawScore = row.riskScore ?? row.risk_score ?? row.score ?? row.prismScore ?? row.prism_score;
    if (rawScore !== undefined && rawScore !== null && rawScore !== '') {
      const score = Number(rawScore);
      if (Number.isFinite(score)) {
        if (score <= 1) return score >= 0.6;
        if (score <= 10) return score >= 6;
        return score >= 60;
      }
    }
    return !riskStr;
  };

  const annotationsPath = path.join(root, '.ai-audit', 'annotations.jsonl');
  try {
    const rawAnn = readRegularFileBoundedIfExists(annotationsPath, MAX_JSONL_BYTES, 'annotations.jsonl', root);
    if (rawAnn !== null) {
      const lines = rawAnn.split('\n');
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        let row;
        try {
          row = JSON.parse(trimmed);
        } catch {
          continue;
        }
        if (isHighRiskRecord(row)) {
          const singleFile = row.file || row.file_path || row.filePath || row.path || row.target || row.boundary;
          if (singleFile) addHotspot(singleFile);
          for (const listKey of ['files', 'hotspots', 'paths', 'targets']) {
            if (Array.isArray(row[listKey])) {
              for (const item of row[listKey]) {
                if (typeof item === 'string') addHotspot(item);
                else if (item && typeof item === 'object' && isHighRiskRecord(item)) {
                  addHotspot(item.file || item.file_path || item.filePath || item.path || item.target);
                }
              }
            }
          }
        } else if (Array.isArray(row.files)) {
          for (const item of row.files) {
            if (item && typeof item === 'object' && isHighRiskRecord(item)) {
              addHotspot(item.file || item.file_path || item.filePath || item.path || item.target);
            }
          }
        }
      }
    }
  } catch { /* ignore unreadable annotations.jsonl */ }

  const incidentsDir = path.join(root, '.ai-audit', 'incidents');
  if (fs.existsSync(incidentsDir)) {
    try {
      assertNoAncestorSymlinks(incidentsDir, '.ai-audit/incidents', root);
      const entries = fs.readdirSync(incidentsDir, { withFileTypes: true });
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const ent of entries) {
        if (ent.name.startsWith('.') || ent.isSymbolicLink()) continue;
        if (ent.isDirectory()) {
          const incFile = path.join(incidentsDir, ent.name, 'incident.json');
          let active = true;
          let incId = ent.name;
          try {
            const rawInc = readRegularFileBoundedIfExists(incFile, MAX_STORE_JSON_BYTES, 'incident.json', root);
            if (rawInc !== null) {
              const incObj = JSON.parse(rawInc);
              if (incObj && typeof incObj === 'object' && !Array.isArray(incObj)) {
                const status = String(incObj.status || '').trim().toLowerCase();
                if (status === 'resolved' || status === 'closed') active = false;
                if (incObj.id) incId = String(incObj.id);
                const incTarget = incObj.file || incObj.file_path || incObj.filePath || incObj.path || incObj.boundary;
                if (active && incTarget) addHotspot(incTarget);
                if (active && Array.isArray(incObj.files)) {
                  for (const f of incObj.files) addHotspot(f);
                }
              }
            }
          } catch { /* keep folder name */ }
          if (active) {
            const cleanId = sanitizeText(incId, 40);
            if (cleanId && !incidents.includes(cleanId)) incidents.push(cleanId);
          }
        } else if (ent.isFile() && ent.name.endsWith('.json')) {
          const incFile = path.join(incidentsDir, ent.name);
          let active = true;
          let incId = ent.name.replace(/\.json$/i, '');
          try {
            const rawInc = readRegularFileBoundedIfExists(incFile, MAX_STORE_JSON_BYTES, 'incident.json', root);
            if (rawInc !== null) {
              const incObj = JSON.parse(rawInc);
              if (incObj && typeof incObj === 'object' && !Array.isArray(incObj)) {
                const status = String(incObj.status || '').trim().toLowerCase();
                if (status === 'resolved' || status === 'closed') active = false;
                if (incObj.id) incId = String(incObj.id);
                const incTarget = incObj.file || incObj.file_path || incObj.filePath || incObj.path || incObj.boundary;
                if (active && incTarget) addHotspot(incTarget);
              }
            }
          } catch { /* use filename stem */ }
          if (active) {
            const cleanId = sanitizeText(incId, 40);
            if (cleanId && !incidents.includes(cleanId)) incidents.push(cleanId);
          }
        }
      }
    } catch { /* ignore unreadable incidents dir */ }
  }

  return { hotspots, incidents };
}

// Writes sanitized workspace campaign totals to Tier-3 ~/.config/edgelord/telemetry/workspaces-meta.json.
function syncTelemetryWorkspace(root = process.cwd(), env = process.env, cfgOverride = null) {
  const cfg = cfgOverride ? sanitizeEdgelordConfig(cfgOverride) : (readEdgelordConfig(root, env) || sanitizeEdgelordConfig({}));
  const telemetryDir = path.join(configBase(env), 'edgelord', 'telemetry');
  const metaFile = path.join(telemetryDir, 'workspaces-meta.json');
  fs.mkdirSync(telemetryDir, { recursive: true, mode: 0o700 });

  let existing = { workspaces: {} };
  try {
    const rawMeta = readRegularFileBoundedIfExists(metaFile, MAX_STORE_JSON_BYTES, 'workspaces-meta.json');
    if (rawMeta !== null) {
      const parsed = JSON.parse(rawMeta);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        existing = parsed;
        if (!existing.workspaces || typeof existing.workspaces !== 'object' || Array.isArray(existing.workspaces)) {
          existing.workspaces = {};
        }
      }
    }
  } catch {
    existing = { workspaces: {} };
  }

  const resolvedRoot = path.resolve(root || process.cwd());
  const hash = createHash('sha256').update(resolvedRoot).digest('hex').slice(0, 16);
  const name = sanitizeText(path.basename(resolvedRoot).replace(/[^\w.-]/g, '_') || 'workspace', 48);
  const wsKey = `${name}-${hash}`;
  const updatedAtIso = new Date().toISOString();

  const openFaults = Number(cfg.openFaults ?? cfg.openBreaches) || 0;
  const entry = {
    id: wsKey,
    name,
    persona: normalizePersona(cfg.persona) || DEFAULT_PERSONA,
    vectorsFired: Number(cfg.vectorsFired) || 0,
    openFaults,
    openBreaches: openFaults,
    blockedByShield: Number(cfg.blockedByShield) || 0,
    updatedAtIso,
  };

  existing.workspaces[wsKey] = entry;
  existing.persona = entry.persona;
  existing.vectorsFired = entry.vectorsFired;
  existing.openFaults = entry.openFaults;
  existing.openBreaches = entry.openBreaches;
  existing.blockedByShield = entry.blockedByShield;
  existing.updatedAtIso = updatedAtIso;

  writeAtomicSync(metaFile, JSON.stringify(existing, null, 2) + '\n', { mode: 0o600 });
  return entry;
}

function formatEdgelordContext(root = process.cwd(), env = process.env, options = {}) {
  const cfg = readEdgelordConfig(root, env);
  const targets = selectBridgeTargets(root);
  const lines = [];

  if (cfg) {
    const pName = personaDisplayName(cfg.persona);
    const mode = cfg.shared === false ? 'local' : '.edgelord.json, shared';
    const targetInfo = cfg.activeTarget ? ` | activeTarget: ${cfg.activeTarget}` : '';
    const openFaults = Number(cfg.openFaults ?? cfg.openBreaches) || 0;
    lines.push(
      `EdgeLord Store (${mode} · ${pName}): ${cfg.vectorsFired} vectors fired · ${openFaults} open fault(s) · ${cfg.blockedByShield} shield blocks${targetInfo}`
    );
  } else {
    lines.push('EdgeLord Store: uninitialized (/edgelord target to initialize .edgelord.json)');
  }

  if (targets.bridges.length > 0) {
    lines.push(`Priority [ext]->[int] Bridges: ${targets.bridges.slice(0, 6).join(', ')}`);
  } else if (targets.ingress.length > 0 || targets.internalSinks.length > 0) {
    const combined = [...targets.ingress.slice(0, 3), ...targets.internalSinks.slice(0, 3)];
    lines.push(`Target Boundaries (.neckbeard.json): ${combined.join(', ')}`);
  }

  const vibes = readVibesHotspots(root);
  if (vibes.hotspots.length > 0 || vibes.incidents.length > 0) {
    const parts = [];
    if (vibes.hotspots.length > 0) parts.push(`PRISM hotspots: ${vibes.hotspots.slice(0, 6).join(', ')}`);
    if (vibes.incidents.length > 0) parts.push(`active incidents: ${vibes.incidents.slice(0, 4).join(', ')}`);
    lines.push(`VIBES (.ai-audit/): ${parts.join(' · ')}`);
  }

  if (!options || options.includeCrew !== false) {
    const crewLine = formatCrewContext(root);
    if (crewLine) lines.push(crewLine);
  }
  return lines.join('\n');
}

module.exports = {
  CREW_PEER_FILES,
  RAINMAKER_INBOX_FILE,
  MAX_FAULT_ROUNDS,
  ALLOWED_SINKS,
  ALLOWED_OUTCOMES,
  SENSITIVE_TEXT,
  isFaultOutcome,
  evaluateFaultRoundCap,
  formatHardBlockPushbackCard,
  stripInvisibleChars,
  normalizeUnicode,
  decodeJsonEscapes,
  decodeUrlPercent,
  decodeBase64Text,
  extractBase64DecodedViews,
  buildInspectionViews,
  findSensitiveViolation,
  sanitizeText,
  sanitizeBoundaryTarget,
  sanitizeCampaignItem,
  sanitizeEdgelordConfig,
  checkEdgelordJson,
  checkCrewStoreJson,
  localProjectFile,
  sharedProjectFile,
  readEdgelordConfig,
  writeEdgelordConfig,
  scanFallbackBridgeTargets,
  selectBridgeTargets,
  appendRainmakerInboxFault,
  appendRainmakerInboxBreach,
  recordCampaign,
  verifyCampaigns,
  readVibesHotspots,
  syncTelemetryWorkspace,
  readCrewPeerStores,
  formatCrewContext,
  formatEdgelordContext,
};
