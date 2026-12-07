'use strict';
// Loopback-only OpenAPI property fuzzing & network fault injection adapters for EdgeLord.
// Pure Node >= 18 stdlib; zero external npm dependencies.
// Reuses lib/fs-safe.js, hooks/campaign.js, and engine/chaos-runner.js primitives with:
//   - fail-closed loopback validation (127.0.0.1, ::1, [::1], localhost only)
//   - shell: false everywhere with scrubbed child environments
//   - deterministic Toxiproxy fault profiles and guaranteed cleanup
//   - bounded <= 8 KiB sanitized JSON summaries with raw artifacts under .local/edgelord/

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  sanitizeText,
  findSensitiveViolation,
} = require('../hooks/campaign');
const {
  MAX_SUMMARY_BYTES,
  scrubChildEnv,
  normalizeSeed,
  compactSummary,
} = require('./chaos-runner');

const MAX_SCHEMA_BYTES = 16 * 1024 * 1024;
const MAX_REPORT_BYTES = 8 * 1024 * 1024;
const MAX_CHILD_BUFFER_BYTES = 8 * 1024 * 1024;
const PROBE_TIMEOUT_MS = 5000;

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const ALLOWED_HTTP_SCHEMES = new Set(['http:', 'https:']);
const ALLOWED_LOAD_TOOLS = new Set(['k6', 'vegeta']);
const ALLOWED_HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const ALLOWED_TOXIC_STREAMS = new Set(['downstream', 'upstream']);

const SAFE_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_CHECKS_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*(?:,[A-Za-z0-9][A-Za-z0-9_-]*)*$/;
const LOOPBACK_ORIGIN_MASK_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?(?=$|\/|\?|#)/i;
const LOOPBACK_HOSTPORT_RE = /^(?:127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$/i;
const CONTROL_OR_WS_RE = /[\u0000-\u0020\u007f]/;
const DIGITS_ONLY_RE = /^\d{1,5}$/;

const INSTALL_HINTS = Object.freeze({
  schemathesis: 'node scripts/install-tools.js --tools schemathesis',
  toxiproxy: 'node scripts/install-tools.js --tools toxiproxy',
  k6: 'node scripts/install-tools.js --tools k6',
  vegeta: 'node scripts/install-tools.js --tools vegeta',
});

const TOXIPROXY_PROFILES = Object.freeze({
  latency: Object.freeze({
    defaults: Object.freeze({ latency: 500, jitter: 50 }),
    schema: Object.freeze({
      latency: Object.freeze({ min: 0, max: 600000 }),
      jitter: Object.freeze({ min: 0, max: 600000 }),
    }),
  }),
  timeout: Object.freeze({
    defaults: Object.freeze({ timeout: 1000 }),
    schema: Object.freeze({
      timeout: Object.freeze({ min: 0, max: 600000 }),
    }),
  }),
  reset_peer: Object.freeze({
    defaults: Object.freeze({ timeout: 0 }),
    schema: Object.freeze({
      timeout: Object.freeze({ min: 0, max: 600000 }),
    }),
  }),
  limit_data: Object.freeze({
    defaults: Object.freeze({ bytes: 1024 }),
    schema: Object.freeze({
      bytes: Object.freeze({ min: 0, max: 1024 * 1024 * 1024 }),
    }),
  }),
  bandwidth: Object.freeze({
    defaults: Object.freeze({ rate: 64 }),
    schema: Object.freeze({
      rate: Object.freeze({ min: 0, max: 1024 * 1024 }),
    }),
  }),
  slicer: Object.freeze({
    defaults: Object.freeze({ average_size: 64, size_variation: 16, delay: 10 }),
    schema: Object.freeze({
      average_size: Object.freeze({ min: 1, max: 1024 * 1024 }),
      size_variation: Object.freeze({ min: 0, max: 1024 * 1024 }),
      delay: Object.freeze({ min: 0, max: 600000 }),
    }),
  }),
});

function generateRunId(prefix = 'loopback') {
  const safePrefix = String(prefix || 'loopback').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 16) || 'loopback';
  const stamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
  const rand = crypto.randomBytes(3).toString('hex');
  return `${safePrefix}-${stamp}-${rand}`;
}

function parseStrictPort(portStr, label = 'target') {
  if (!DIGITS_ONLY_RE.test(portStr)) {
    throw new Error(`Invalid port in ${label}`);
  }
  if (portStr.length > 1 && portStr.startsWith('0')) {
    throw new Error(`Invalid leading-zero port in ${label}`);
  }
  const num = Number(portStr);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new Error(`Port out of range (1-65535) in ${label}`);
  }
  return num;
}

function normalizeCanonicalLoopbackHost(rawHost, label = 'target') {
  if (typeof rawHost !== 'string' || !rawHost) {
    throw new Error(`Missing host in ${label}`);
  }
  const lower = rawHost.toLowerCase();
  if (lower === '127.0.0.1' || lower === 'localhost') {
    return { hostname: lower, bracketedHost: lower };
  }
  if (lower === '::1' || lower === '[::1]') {
    return { hostname: '::1', bracketedHost: '[::1]' };
  }
  throw new Error(`Refusing non-loopback host in ${label}: only 127.0.0.1, ::1, [::1], or localhost are permitted`);
}

/**
 * Fail-closed loopback validator for URLs and host[:port] addresses.
 * Permits ONLY 127.0.0.1, ::1, [::1], or localhost (and http/https schemes when a URL is given).
 * Rejects external hosts, IPv4-mapped IPv6, obfuscated/shorthand IPv4, wildcard addresses,
 * credentials-in-URL, backslashes, control chars, whitespace, and non-http/https schemes.
 *
 * @param {string} urlOrHost
 * @param {{ label?: string, requireUrl?: boolean, requireHostPort?: boolean }} [options]
 */
function assertLoopbackTarget(urlOrHost, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const label = typeof opts.label === 'string' && opts.label.trim() ? opts.label.trim() : 'target';

  if (typeof urlOrHost !== 'string') {
    throw new Error(`Invalid ${label}: expected non-empty string`);
  }
  const trimmed = urlOrHost.trim();
  if (!trimmed) {
    throw new Error(`Invalid ${label}: empty target`);
  }
  if (trimmed !== urlOrHost || CONTROL_OR_WS_RE.test(trimmed)) {
    throw new Error(`Refusing ${label}: whitespace or control characters are not allowed`);
  }
  if (trimmed.includes('\\')) {
    throw new Error(`Refusing ${label}: backslash characters are not allowed`);
  }

  const schemeSepIdx = trimmed.indexOf('://');
  if (schemeSepIdx !== -1) {
    const rawScheme = trimmed.slice(0, schemeSepIdx).toLowerCase();
    if (rawScheme !== 'http' && rawScheme !== 'https') {
      throw new Error(`Refusing non-http(s) scheme "${rawScheme}:" in ${label}`);
    }

    const afterScheme = trimmed.slice(schemeSepIdx + 3);
    let authorityEnd = afterScheme.length;
    for (const delim of ['/', '?', '#']) {
      const idx = afterScheme.indexOf(delim);
      if (idx !== -1 && idx < authorityEnd) authorityEnd = idx;
    }
    const rawAuthority = afterScheme.slice(0, authorityEnd);
    if (!rawAuthority) {
      throw new Error(`Invalid ${label}: missing host authority`);
    }
    if (rawAuthority.includes('@')) {
      throw new Error(`Refusing credentials-in-URL in ${label}`);
    }

    let rawHost;
    let rawPort = null;
    if (rawAuthority.startsWith('[')) {
      const closeIdx = rawAuthority.indexOf(']');
      if (closeIdx === -1) {
        throw new Error(`Invalid IPv6 bracket notation in ${label}`);
      }
      rawHost = rawAuthority.slice(0, closeIdx + 1);
      const rest = rawAuthority.slice(closeIdx + 1);
      if (rest) {
        if (!rest.startsWith(':')) {
          throw new Error(`Malformed authority after IPv6 literal in ${label}`);
        }
        rawPort = rest.slice(1);
      }
    } else {
      const firstColon = rawAuthority.indexOf(':');
      const lastColon = rawAuthority.lastIndexOf(':');
      if (firstColon !== lastColon) {
        throw new Error(`Invalid host/port syntax in ${label} (IPv6 literals must be bracketed)`);
      }
      if (firstColon !== -1) {
        rawHost = rawAuthority.slice(0, firstColon);
        rawPort = rawAuthority.slice(firstColon + 1);
      } else {
        rawHost = rawAuthority;
      }
    }

    const { hostname, bracketedHost } = normalizeCanonicalLoopbackHost(rawHost, label);
    const port = rawPort !== null ? parseStrictPort(rawPort, label) : null;

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`Malformed URL in ${label}`);
    }
    if (!ALLOWED_HTTP_SCHEMES.has(parsed.protocol)) {
      throw new Error(`Refusing non-http(s) scheme "${parsed.protocol}" in ${label}`);
    }
    if (parsed.username !== '' || parsed.password !== '') {
      throw new Error(`Refusing credentials-in-URL in ${label}`);
    }

    const parsedHostClean = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!ALLOWED_LOOPBACK_HOSTS.has(parsedHostClean) || parsedHostClean !== hostname) {
      throw new Error(`Refusing non-loopback host in ${label}`);
    }

    const effectivePort = port !== null ? port : (parsed.protocol === 'https:' ? 443 : 80);
    const hostPort = `${bracketedHost}:${effectivePort}`;
    if (opts.requireHostPort && port === null) {
      throw new Error(`Missing explicit port in ${label}`);
    }

    return {
      raw: trimmed,
      isUrl: true,
      protocol: parsed.protocol,
      hostname,
      bracketedHost,
      port,
      effectivePort,
      hostPort,
      origin: parsed.origin,
      url: parsed.toString(),
    };
  }

  // No "://" present — reject any non-URL scheme prefix (e.g., file:, javascript:, data:)
  // and only accept canonical bare loopback hosts or host:port forms.
  if (opts.requireUrl) {
    throw new Error(`Invalid ${label}: expected http:// or https:// loopback URL`);
  }
  if (trimmed.includes('@') || trimmed.includes('/') || trimmed.includes('?') || trimmed.includes('#')) {
    throw new Error(`Refusing malformed or credentialed ${label}`);
  }

  let rawHost;
  let rawPort = null;
  if (trimmed === '::1' || trimmed === '[::1]') {
    rawHost = trimmed;
  } else if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) {
      throw new Error(`Invalid IPv6 bracket notation in ${label}`);
    }
    rawHost = trimmed.slice(0, closeIdx + 1);
    const rest = trimmed.slice(closeIdx + 1);
    if (rest) {
      if (!rest.startsWith(':')) {
        throw new Error(`Malformed port after IPv6 literal in ${label}`);
      }
      rawPort = rest.slice(1);
    }
  } else {
    const firstColon = trimmed.indexOf(':');
    const lastColon = trimmed.lastIndexOf(':');
    if (firstColon !== lastColon) {
      throw new Error(`Refusing non-loopback or unbracketed IPv6 target in ${label}`);
    }
    if (firstColon !== -1) {
      rawHost = trimmed.slice(0, firstColon);
      rawPort = trimmed.slice(firstColon + 1);
    } else {
      rawHost = trimmed;
    }
  }

  const { hostname, bracketedHost } = normalizeCanonicalLoopbackHost(rawHost, label);
  const port = rawPort !== null ? parseStrictPort(rawPort, label) : null;
  if (opts.requireHostPort && port === null) {
    throw new Error(`Invalid ${label}: expected loopback host:port`);
  }

  return {
    raw: trimmed,
    isUrl: false,
    protocol: null,
    hostname,
    bracketedHost,
    port,
    effectivePort: port,
    hostPort: port !== null ? `${bracketedHost}:${port}` : bracketedHost,
    origin: null,
    url: null,
  };
}

/**
 * Probes a live loopback HTTP(S) target WITHOUT following redirects and fails closed
 * if a 3xx Location header attempts to escape loopback (e.g., cloud metadata 169.254.169.254
 * or any external/non-http(s) origin).
 *
 * @param {string} targetUrl
 * @param {{ method?: string, timeoutMs?: number, allowUnreachable?: boolean }} [options]
 */
function verifyLoopbackNoExternalRedirect(targetUrl, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const target = assertLoopbackTarget(targetUrl, { label: 'targetUrl', requireUrl: true });
  const parsed = new URL(target.url);
  const method = String(opts.method || 'GET').trim().toUpperCase();
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new Error(`Unsupported HTTP method "${method}"`);
  }
  const timeoutMs = Math.max(200, Math.min(10000, Math.floor(Number(opts.timeoutMs) || 2500)));
  const allowUnreachable = opts.allowUnreachable === true;
  const transport = parsed.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishOk = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = transport.request(
      {
        hostname: target.hostname,
        port: target.effectivePort,
        path: `${parsed.pathname || '/'}${parsed.search || ''}`,
        method,
        timeout: timeoutMs,
        headers: {
          'user-agent': 'edgelord-loopback-preflight/1',
          connection: 'close',
        },
      },
      (res) => {
        const statusCode = Number(res.statusCode) || 0;
        const rawLocation = res.headers && typeof res.headers.location === 'string'
          ? res.headers.location.trim()
          : '';
        // Immediately drain/destroy without following any redirect.
        res.resume();
        res.destroy();

        if (statusCode >= 300 && statusCode < 400 && rawLocation) {
          let resolvedLocation;
          try {
            resolvedLocation = new URL(rawLocation, target.url).toString();
          } catch {
            finishErr(new Error(`Refusing malformed redirect Location from loopback target (HTTP ${statusCode})`));
            return;
          }
          try {
            const locTarget = assertLoopbackTarget(resolvedLocation, {
              label: 'redirect Location',
              requireUrl: true,
            });
            finishOk({
              ok: true,
              reachable: true,
              redirected: true,
              statusCode,
              location: locTarget.origin,
            });
            return;
          } catch (err) {
            finishErr(
              new Error(
                `Refusing off-loopback redirect (HTTP ${statusCode}) to non-loopback Location: ${err && err.message ? err.message : String(err)}`
              )
            );
            return;
          }
        }

        finishOk({
          ok: true,
          reachable: true,
          redirected: false,
          statusCode,
          location: null,
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error(`Loopback preflight timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' }));
    });

    req.on('error', (err) => {
      const code = err && err.code ? String(err.code) : null;
      if (allowUnreachable) {
        finishOk({
          ok: true,
          reachable: false,
          redirected: false,
          statusCode: null,
          location: null,
          errorCode: code,
        });
        return;
      }
      finishErr(err);
    });

    req.end();
  });
}

function validateSafeIdentifier(value, label) {
  if (typeof value !== 'string' || !SAFE_IDENTIFIER_RE.test(value)) {
    throw new Error(`Invalid ${label}: must match ${SAFE_IDENTIFIER_RE.source}`);
  }
  return value;
}

function validateOutDirectory(outDir, cwd) {
  if (typeof outDir !== 'string' || !outDir.trim()) {
    throw new Error('Invalid outDir: expected non-empty path');
  }
  if (outDir.includes('\0')) {
    throw new Error('Refusing NUL byte in outDir');
  }
  const resolved = path.isAbsolute(outDir) ? path.resolve(outDir) : path.resolve(cwd, outDir);
  assertNoAncestorSymlinks(resolved, 'outDir');
  const existing = assertNotSymlinkIfExists(resolved, 'outDir');
  if (existing && !existing.isDirectory()) {
    throw new Error(`outDir exists and is not a directory: ${resolved}`);
  }
  return resolved;
}

function validateSchemaFile(schemaPath, cwd) {
  if (typeof schemaPath !== 'string' || !schemaPath.trim()) {
    throw new Error('Invalid schemaPath: expected non-empty file path');
  }
  if (schemaPath.includes('\0')) {
    throw new Error('Refusing NUL byte in schemaPath');
  }
  const resolved = path.isAbsolute(schemaPath) ? path.resolve(schemaPath) : path.resolve(cwd, schemaPath);
  assertNoAncestorSymlinks(resolved, 'schemaPath');
  const st = assertNotSymlinkIfExists(resolved, 'schemaPath');
  if (!st) {
    throw new Error(`Schema file does not exist: ${path.basename(resolved)}`);
  }
  if (!st.isFile()) {
    throw new Error(`Schema path is not a regular file: ${path.basename(resolved)}`);
  }
  if (st.size > MAX_SCHEMA_BYTES) {
    throw new Error(`Schema file exceeds ${MAX_SCHEMA_BYTES}-byte limit`);
  }
  // Verify regular-file readability with O_NOFOLLOW via fs-safe bounded read.
  readRegularFileBounded(resolved, MAX_SCHEMA_BYTES, 'schemaPath');
  return resolved;
}

function formatDisplayPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath).split(path.sep).join('/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && !findSensitiveViolation(rel)) {
    return rel.startsWith('.') ? rel : `./${rel}`;
  }
  return path.basename(absPath).replace(/[^A-Za-z0-9._-]/g, '_') || 'artifact';
}

function formatSafeLoopbackDisplayUrl(target) {
  if (!target || !target.url) return '';
  try {
    const parsed = new URL(target.url);
    const segments = parsed.pathname.split('/');
    const safeSegments = segments.map((seg) => {
      if (!seg) return '';
      if (findSensitiveViolation(seg) || sanitizeText(seg, 128) !== seg) {
        return '[redacted]';
      }
      return seg;
    });
    let safePath = safeSegments.join('/');
    if (!safePath.startsWith('/')) safePath = `/${safePath}`;
    if (findSensitiveViolation(safePath)) {
      safePath = '/[redacted]';
    }
    const base = `${parsed.origin}${safePath}`;
    return parsed.search ? `${base}?[redacted]` : base;
  } catch {
    return target.origin || '';
  }
}

function resolveAdapterRunId(rawId, prefix) {
  if (rawId === undefined || rawId === null || rawId === '') {
    return generateRunId(prefix);
  }
  if (typeof rawId !== 'string') {
    throw new Error('Invalid run id: expected string');
  }
  const trimmed = rawId.trim();
  if (!SAFE_IDENTIFIER_RE.test(trimmed) || trimmed.includes('..') || findSensitiveViolation(trimmed)) {
    throw new Error('Invalid run id: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without ".." or sensitive tokens');
  }
  return trimmed;
}

function runShellFree(command, args, options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const env = scrubChildEnv(options.env || process.env);
  const timeout = Math.max(1000, Math.min(600000, Math.floor(Number(options.timeoutMs) || 60000)));
  const maxBuffer = Math.max(4096, Math.min(MAX_CHILD_BUFFER_BYTES, Math.floor(Number(options.maxBuffer) || MAX_CHILD_BUFFER_BYTES)));

  return new Promise((resolve) => {
    const startedAt = Date.now();
    let child;
    try {
      child = spawn(command, args, {
        cwd,
        shell: false,
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      resolve({
        command,
        args: [...args],
        exitCode: null,
        signal: null,
        timedOut: false,
        errorCode: err && err.code ? String(err.code) : null,
        error: String((err && err.message) || err),
        stdout: '',
        stderr: '',
        elapsedMs: Date.now() - startedAt,
      });
      return;
    }

    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let settled = false;
    let spawnErr = null;
    let killTimer = null;

    const finish = (exitCode, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({
        command,
        args: [...args],
        exitCode: typeof exitCode === 'number' ? exitCode : null,
        signal: signal || null,
        timedOut,
        errorCode: spawnErr && spawnErr.code ? String(spawnErr.code) : (timedOut ? 'ETIMEDOUT' : null),
        error: spawnErr ? String(spawnErr.message || spawnErr.code || spawnErr) : (timedOut ? `Timed out after ${timeout}ms` : null),
        stdout: Buffer.concat(stdoutChunks, stdoutBytes).toString('utf8'),
        stderr: Buffer.concat(stderrChunks, stderrBytes).toString('utf8'),
        elapsedMs: Date.now() - startedAt,
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGTERM'); } catch { /* ignore */ }
      killTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }, 1500);
      if (typeof killTimer.unref === 'function') killTimer.unref();
    }, timeout);
    if (typeof timer.unref === 'function') timer.unref();

    child.stdout.on('data', (chunk) => {
      if (stdoutBytes >= maxBuffer) return;
      const remaining = maxBuffer - stdoutBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      stdoutChunks.push(slice);
      stdoutBytes += slice.length;
    });

    child.stderr.on('data', (chunk) => {
      if (stderrBytes >= maxBuffer) return;
      const remaining = maxBuffer - stderrBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      stderrChunks.push(slice);
      stderrBytes += slice.length;
    });

    child.on('error', (err) => {
      spawnErr = err;
      finish(null, null);
    });

    child.on('close', (code, signal) => {
      finish(code, signal);
    });

    child.stdin.on('error', () => { /* ignore EPIPE if child closes early */ });
    if (options.input !== undefined && options.input !== null) {
      child.stdin.end(options.input);
    } else {
      child.stdin.end();
    }
  });
}

async function probeBinary(command, args, options = {}) {
  const res = await runShellFree(command, args, {
    cwd: options.cwd,
    env: options.env,
    timeoutMs: PROBE_TIMEOUT_MS,
    maxBuffer: 256 * 1024,
  });

  if (res.error || res.exitCode !== 0) {
    return {
      available: false,
      version: null,
      rawVersion: null,
      reason: res.errorCode === 'ENOENT'
        ? `${command} binary not found on PATH`
        : `${command} probe failed (exit ${res.exitCode === null ? 'error' : res.exitCode})`,
    };
  }

  const rawOut = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  const firstLine = rawOut.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || '';
  return {
    available: true,
    version: sanitizeText(firstLine, 96),
    rawVersion: firstLine,
    reason: null,
  };
}

function parseMajorVersion(versionText) {
  if (typeof versionText !== 'string') return null;
  const m = versionText.match(/\b(\d+)\.\d+/);
  return m ? Number(m[1]) : null;
}

function resolveRawLogOptions(id, options, cwd) {
  const explicitOutPath = options.outPath || options.out;
  if (typeof explicitOutPath === 'string' && explicitOutPath.trim()) {
    if (explicitOutPath.includes('\0')) {
      throw new Error('Refusing NUL byte in outPath');
    }
    const resolvedOutPath = path.isAbsolute(explicitOutPath)
      ? path.resolve(explicitOutPath)
      : path.resolve(cwd, explicitOutPath);
    return {
      cwd,
      outPath: resolvedOutPath,
      outDirResolved: path.dirname(resolvedOutPath),
      writeRawLog: options.writeRawLog !== false,
    };
  }
  if (typeof options.outDir === 'string' && options.outDir.trim()) {
    const resolvedDir = validateOutDirectory(options.outDir, cwd);
    return {
      cwd,
      outPath: path.join(resolvedDir, `${id}.json`),
      outDirResolved: resolvedDir,
      writeRawLog: options.writeRawLog !== false,
    };
  }
  const defaultDir = path.join(cwd, '.local', 'edgelord');
  return {
    cwd,
    outDirResolved: defaultDir,
    writeRawLog: options.writeRawLog !== false,
  };
}

function sanitizeExtraString(str) {
  if (LOOPBACK_HOSTPORT_RE.test(str)) return str;
  // Preserve canonical loopback origin while inspecting/redacting any suffix (path/args/tokens).
  const originMatch = str.match(LOOPBACK_ORIGIN_MASK_RE);
  if (originMatch) {
    const origin = originMatch[0];
    const rest = str.slice(origin.length);
    if (!rest) return origin;
    if (!findSensitiveViolation(rest)) return str;
    return `${origin}/[redacted]`;
  }
  // Handle "METHOD http://127.0.0.1:8080/..." style strings (e.g. vegeta stdinTarget).
  const methodUrlMatch = str.match(/^([A-Z]{3,7}\s+)(https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?)([\s\S]*)$/i);
  if (methodUrlMatch) {
    const [, prefix, origin, rest] = methodUrlMatch;
    if (!rest || !findSensitiveViolation(rest)) return str;
    return `${prefix}${origin}/[redacted]`;
  }
  if (findSensitiveViolation(str)) {
    const cleaned = sanitizeText(str, 240);
    return findSensitiveViolation(cleaned) ? '[redacted]' : cleaned;
  }
  return str;
}

const MAX_EXTRA_WALK_NODES = 4096;

function sanitizeExtraValue(value, depth = 0, seen = new WeakSet(), budget = { nodes: 0 }) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : 0;
  if (typeof value === 'string') return sanitizeExtraString(value);
  if (depth > 6 || budget.nodes >= MAX_EXTRA_WALK_NODES) return '[truncated]';
  if (typeof value === 'object') {
    if (seen.has(value)) return '[circular]';
    seen.add(value);
    budget.nodes += 1;
    try {
      if (Array.isArray(value)) {
        return value.slice(0, 64).map((item) => sanitizeExtraValue(item, depth + 1, seen, budget));
      }
      const out = {};
      for (const key of Object.keys(value)) {
        if (budget.nodes >= MAX_EXTRA_WALK_NODES) break;
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
        const safeKey = findSensitiveViolation(key) ? '[redacted]' : key;
        const v = value[key];
        if (v === undefined) continue;
        out[safeKey] = sanitizeExtraValue(v, depth + 1, seen, budget);
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }
  return sanitizeExtraString(String(value));
}

/**
 * Produces a bounded <= 8 KiB JSON summary by delegating core sanitization and atomic raw-log
 * persistence to engine/chaos-runner.js compactSummary(), then attaching strictly bounded
 * adapter metadata (plan, metrics, cleanup, dryRun) while preserving the hard UTF-8 byte cap.
 */
function finalizeBoundedSummary(rawReport, extraFields, options = {}) {
  const maxBytes = Math.max(
    512,
    Math.min(MAX_SUMMARY_BYTES, Math.floor(Number(options.maxBytes) || MAX_SUMMARY_BYTES))
  );

  const summary = compactSummary(rawReport, {
    cwd: options.cwd,
    outPath: options.outPath,
    writeRawLog: options.writeRawLog,
    maxBytes,
  });

  if (extraFields && typeof extraFields === 'object') {
    for (const [key, value] of Object.entries(extraFields)) {
      if (value === undefined) continue;
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      summary[key] = sanitizeExtraValue(value);
    }
  }

  const measure = () => Buffer.byteLength(JSON.stringify(summary), 'utf8');
  if (measure() > maxBytes) {
    summary.truncated = true;
    // Drop optional bulky adapter fields progressively before touching core summary keys.
    for (const dropKey of ['plan', 'metrics', 'cleanup', 'toolVersion', 'exitCode', 'timedOut', 'dryRun', 'toolAvailable']) {
      if (measure() <= maxBytes) break;
      if (Object.prototype.hasOwnProperty.call(summary, dropKey)) {
        delete summary[dropKey];
      }
    }
    if (Array.isArray(summary.minimalReproducers) && summary.minimalReproducers.length > 0 && measure() > maxBytes) {
      const full = summary.minimalReproducers;
      let lo = 0;
      let hi = full.length;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        summary.minimalReproducers = full.slice(0, mid);
        if (measure() <= maxBytes) lo = mid;
        else hi = mid - 1;
      }
      summary.minimalReproducers = full.slice(0, lo);
    }
    for (const optKey of ['reason', 'installHint', 'tool']) {
      if (measure() <= maxBytes) break;
      if (Object.prototype.hasOwnProperty.call(summary, optKey)) {
        delete summary[optKey];
      }
    }
  }

  return summary;
}

function extractFailureLines(stdout, stderr, maxItems = 8) {
  const combined = `${stdout || ''}\n${stderr || ''}`;
  const lines = combined
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const picked = [];
  for (const line of lines) {
    if (picked.length >= maxItems) break;
    if (/(?:fail|error|exception|violation|5\d\d|timeout|refused|rejected|invalid)/i.test(line)) {
      picked.push(sanitizeText(line, 200));
    }
  }
  if (picked.length === 0 && lines.length > 0) {
    picked.push(sanitizeText(lines[lines.length - 1], 200));
  }
  return picked;
}

/**
 * Loopback-only OpenAPI property fuzzing adapter wrapping `schemathesis`.
 * Validates schemaPath (no ancestor/leaf symlinks) and baseUrl (loopback only),
 * enforces shell: false + scrubbed env, supports --dry-run, falls back gracefully
 * with status 'tool-missing', and caps returned JSON at <= 8 KiB.
 *
 * @param {{
 *   schemaPath?: string,
 *   schema?: string,
 *   baseUrl?: string,
 *   url?: string,
 *   maxExamples?: number,
 *   timeoutMs?: number,
 *   outDir?: string,
 *   outPath?: string,
 *   out?: string,
 *   dryRun?: boolean,
 *   seed?: number|string,
 *   checks?: string|string[],
 *   cwd?: string,
 *   env?: Record<string, string>,
 *   writeRawLog?: boolean,
 *   maxBytes?: number,
 * }} [options]
 */
async function runSchemathesisFuzz(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const cwd = path.resolve(opts.cwd || process.cwd());
  const id = resolveAdapterRunId(opts.id, 'openapi');
  const seed = normalizeSeed(opts.seed);

  const schemaInput = opts.schemaPath !== undefined ? opts.schemaPath : opts.schema;
  const baseUrlInput = opts.baseUrl !== undefined ? opts.baseUrl : opts.url;

  // Fail-closed validation BEFORE probing or executing any tool.
  const target = assertLoopbackTarget(baseUrlInput, { label: 'baseUrl', requireUrl: true });
  const resolvedSchema = validateSchemaFile(schemaInput, cwd);

  const maxExamples = Math.max(1, Math.min(10000, Math.floor(Number(opts.maxExamples) || 50)));
  const timeoutMs = Math.max(1000, Math.min(600000, Math.floor(Number(opts.timeoutMs) || 60000)));
  const checksRaw = Array.isArray(opts.checks) ? opts.checks.join(',') : String(opts.checks || 'all').trim();
  if (checksRaw.length > 256 || !SAFE_CHECKS_RE.test(checksRaw)) {
    throw new Error('Invalid schemathesis checks specification');
  }

  const logOpts = resolveRawLogOptions(id, opts, cwd);
  const probe = await probeBinary('schemathesis', ['--version'], { cwd, env: opts.env });
  const majorVersion = parseMajorVersion(probe.rawVersion);
  const urlFlag = majorVersion === 3 ? '--base-url' : '--url';

  const reportDir = path.resolve(
    logOpts.outDirResolved || path.dirname(logOpts.outPath || path.join(cwd, '.local', 'edgelord', `${id}.json`))
  );
  const reportJsonPath = path.join(reportDir, `${id}-schemathesis.json`);
  if (path.dirname(path.resolve(reportJsonPath)) !== reportDir) {
    throw new Error('Refusing schemathesis report path escape outside report directory');
  }

  const buildArgs = (urlArg, schemaArg, reportArg) => {
    const argv = [
      'run',
      urlFlag,
      urlArg,
      '--max-examples',
      String(maxExamples),
      '--checks',
      checksRaw,
      '--no-color',
      '--seed',
      String(seed),
    ];
    if (majorVersion !== 3) {
      argv.push('--generation-database', 'none', '--report', 'json', '--report-json-path', reportArg);
    }
    argv.push(schemaArg);
    return argv;
  };

  const displayUrl = formatSafeLoopbackDisplayUrl(target);
  const displaySchema = formatDisplayPath(resolvedSchema, cwd);
  const displayReport = formatDisplayPath(reportJsonPath, cwd);
  const displayArgs = buildArgs(displayUrl, displaySchema, displayReport);

  if (opts.dryRun === true) {
    const plan = {
      command: 'schemathesis',
      args: displayArgs,
      shell: false,
      target: target.origin,
      schema: displaySchema,
      maxExamples,
      timeoutMs,
      checks: checksRaw,
      seed,
    };
    const rawReport = {
      id,
      kind: 'openapi-fuzz',
      seed,
      status: 'dry-run',
      tool: 'schemathesis',
      toolAvailable: probe.available,
      toolVersion: probe.version,
      installHint: INSTALL_HINTS.schemathesis,
      vectorsFired: 0,
      faults: 0,
      blockedByShield: 0,
      minimalReproducers: [],
      plan,
    };
    return finalizeBoundedSummary(
      rawReport,
      {
        dryRun: true,
        toolAvailable: probe.available,
        ...(probe.version ? { toolVersion: probe.version } : {}),
        plan,
      },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  }

  if (!probe.available) {
    const rawReport = {
      id,
      kind: 'openapi-fuzz',
      seed,
      status: 'tool-missing',
      tool: 'schemathesis',
      installHint: INSTALL_HINTS.schemathesis,
      reason: probe.reason || 'schemathesis binary not found on PATH',
      vectorsFired: 0,
      faults: 0,
      blockedByShield: 0,
      minimalReproducers: [],
    };
    return finalizeBoundedSummary(
      rawReport,
      { toolAvailable: false },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  }

  // Preflight loopback target to refuse 3xx redirects escaping loopback (e.g., 169.254.169.254).
  await verifyLoopbackNoExternalRedirect(target.url, {
    method: 'GET',
    timeoutMs: Math.min(timeoutMs, 2500),
    allowUnreachable: true,
  });

  if (logOpts.writeRawLog) {
    // Ensure report directory exists safely without traversing symlinks BEFORE creating sandboxDir.
    assertNoAncestorSymlinks(reportDir, 'schemathesis reportDir');
    fs.mkdirSync(reportDir, { recursive: true });
    assertNoAncestorSymlinks(reportJsonPath, 'schemathesis reportJsonPath');
    assertNotSymlinkIfExists(reportJsonPath, 'schemathesis reportJsonPath');
  }

  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edgelord-schemathesis-'));
  const effectiveReportJsonPath = logOpts.writeRawLog
    ? reportJsonPath
    : path.join(sandboxDir, `${id}-schemathesis.json`);

  const execArgs = buildArgs(target.url, resolvedSchema, effectiveReportJsonPath);
  let execRes;
  let parsedReport = null;
  try {
    execRes = await runShellFree('schemathesis', execArgs, {
      cwd: sandboxDir,
      env: opts.env,
      timeoutMs,
    });
    if (fs.existsSync(effectiveReportJsonPath)) {
      try {
        const rawJson = readRegularFileBounded(
          effectiveReportJsonPath,
          MAX_REPORT_BYTES,
          'schemathesis report',
          logOpts.writeRawLog ? null : sandboxDir
        );
        parsedReport = JSON.parse(rawJson);
      } catch {
        parsedReport = null;
      }
    }
  } finally {
    try {
      fs.rmSync(sandboxDir, { recursive: true, force: true });
    } catch { /* best-effort sandbox cleanup */ }
  }

  let vectorsFired = 0;
  let faults = 0;
  const minimalReproducers = [];

  if (parsedReport && typeof parsedReport === 'object') {
    const tc = parsedReport.test_cases && typeof parsedReport.test_cases === 'object' ? parsedReport.test_cases : null;
    const total = Number(
      (tc && tc.generated) ??
      parsedReport.total ??
      parsedReport.total_cases ??
      (parsedReport.summary && (parsedReport.summary.total || parsedReport.summary.cases)) ??
      0
    );
    const failed = Number(
      (tc && ((Number(tc.with_failures) || 0) + (Number(tc.errored) || 0))) ??
      parsedReport.failed ??
      (Array.isArray(parsedReport.failures) ? parsedReport.failures.length : parsedReport.failures) ??
      (parsedReport.summary && (parsedReport.summary.failed || parsedReport.summary.failures)) ??
      0
    );
    if (Number.isFinite(total) && total > 0) vectorsFired = Math.floor(total);
    if (Number.isFinite(failed) && failed > 0) faults = Math.floor(failed);
    if (Array.isArray(parsedReport.failures)) {
      for (const item of parsedReport.failures.slice(0, 16)) {
        const desc = typeof item === 'string'
          ? item
          : [item.code, item.type, item.title || item.message || item.operation].filter(Boolean).join(' ') || JSON.stringify(item);
        minimalReproducers.push({
          category: 'openapi',
          vector: sanitizeText(desc, 200),
        });
      }
    }
    if (Array.isArray(parsedReport.errors)) {
      for (const item of parsedReport.errors.slice(0, 8)) {
        const desc = typeof item === 'string'
          ? item
          : [item.type, item.title || item.message].filter(Boolean).join(' ') || JSON.stringify(item);
        minimalReproducers.push({
          category: 'openapi-error',
          vector: sanitizeText(desc, 200),
        });
      }
    }
  }

  const commandFailed = execRes.exitCode !== 0 || Boolean(execRes.error) || execRes.timedOut;
  if (commandFailed && faults === 0) {
    faults = 1;
  }
  if (vectorsFired === 0) {
    vectorsFired = Math.max(1, faults);
  }
  if (faults > 0 && minimalReproducers.length === 0) {
    for (const line of extractFailureLines(execRes.stdout, execRes.stderr, 8)) {
      minimalReproducers.push({
        category: 'openapi',
        vector: line,
      });
    }
    if (execRes.timedOut) {
      minimalReproducers.unshift({
        category: 'openapi',
        vector: `schemathesis timed out after ${timeoutMs}ms`,
      });
    }
  }

  const status = faults > 0 ? 'FAULT' : 'BULLETPROOF';
  const blockedByShield = Math.max(0, vectorsFired - faults);

  const rawReport = {
    id,
    kind: 'openapi-fuzz',
    seed,
    status,
    tool: 'schemathesis',
    toolVersion: probe.version,
    vectorsFired,
    faults,
    blockedByShield,
    minimalReproducers,
    target: target.origin,
    schema: displaySchema,
    maxExamples,
    checks: checksRaw,
    exitCode: execRes.exitCode,
    timedOut: execRes.timedOut,
    elapsedMs: execRes.elapsedMs,
    stdout: execRes.stdout,
    stderr: execRes.stderr,
    parsedReport,
  };

  return finalizeBoundedSummary(
    rawReport,
    {
      toolAvailable: true,
      ...(probe.version ? { toolVersion: probe.version } : {}),
      exitCode: execRes.exitCode,
      timedOut: execRes.timedOut,
    },
    { ...logOpts, maxBytes: opts.maxBytes }
  );
}

function validateToxiproxyProfile(toxicType, attributes) {
  const normalizedType = String(toxicType || '').trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(TOXIPROXY_PROFILES, normalizedType)) {
    throw new Error(
      `Unsupported toxiproxy toxicType "${normalizedType}". Allowed: ${Object.keys(TOXIPROXY_PROFILES).join(', ')}`
    );
  }
  const profile = TOXIPROXY_PROFILES[normalizedType];
  const resolved = { ...profile.defaults };

  if (attributes !== undefined && attributes !== null) {
    if (typeof attributes !== 'object' || Array.isArray(attributes)) {
      throw new Error('Invalid toxiproxy attributes: expected plain object');
    }
    for (const key of Object.keys(attributes)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        throw new Error(`Refusing unsafe attribute key "${key}"`);
      }
      if (!Object.prototype.hasOwnProperty.call(profile.schema, key)) {
        throw new Error(`Unknown attribute "${key}" for toxiproxy profile "${normalizedType}"`);
      }
      const bounds = profile.schema[key];
      const rawAttr = attributes[key];
      if (typeof rawAttr !== 'number' || !Number.isInteger(rawAttr) || rawAttr < bounds.min || rawAttr > bounds.max) {
        throw new Error(
          `Invalid attribute "${key}" for "${normalizedType}": expected integer in [${bounds.min}, ${bounds.max}]`
        );
      }
      resolved[key] = rawAttr;
    }
  }

  return { toxicType: normalizedType, attributes: resolved };
}

/**
 * Loopback-only Toxiproxy network fault injection adapter wrapping `toxiproxy-cli`.
 * Validates loopback on adminUrl, listenAddr, and upstreamAddr; supports deterministic
 * fault profiles (latency, timeout, reset_peer, limit_data, bandwidth, slicer);
 * executes with shell: false + scrubbed env; guarantees deterministic toxic cleanup.
 *
 * @param {{
 *   adminUrl?: string,
 *   proxyName?: string,
 *   listenAddr?: string,
 *   upstreamAddr?: string,
 *   toxicType?: string,
 *   toxicName?: string,
 *   attributes?: Record<string, number>,
 *   toxicity?: number,
 *   stream?: 'downstream'|'upstream',
 *   probeFn?: (ctx: object) => any,
 *   keepProxy?: boolean,
 *   timeoutMs?: number,
 *   outDir?: string,
 *   outPath?: string,
 *   out?: string,
 *   dryRun?: boolean,
 *   seed?: number|string,
 *   cwd?: string,
 *   env?: Record<string, string>,
 *   writeRawLog?: boolean,
 *   maxBytes?: number,
 * }} [options]
 */
async function runToxiproxyFault(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const cwd = path.resolve(opts.cwd || process.cwd());
  const id = resolveAdapterRunId(opts.id, 'toxiproxy');
  const seed = normalizeSeed(opts.seed);

  const adminTarget = assertLoopbackTarget(
    opts.adminUrl !== undefined ? opts.adminUrl : 'http://127.0.0.1:8474',
    { label: 'adminUrl', requireUrl: true }
  );
  const listenTarget = assertLoopbackTarget(
    opts.listenAddr !== undefined ? opts.listenAddr : '127.0.0.1:18080',
    { label: 'listenAddr', requireHostPort: true }
  );
  const upstreamTarget = assertLoopbackTarget(
    opts.upstreamAddr !== undefined ? opts.upstreamAddr : '127.0.0.1:8080',
    { label: 'upstreamAddr', requireHostPort: true }
  );

  const proxyName = validateSafeIdentifier(
    opts.proxyName !== undefined ? String(opts.proxyName) : 'edgelord-chaos-proxy',
    'proxyName'
  );
  const { toxicType, attributes } = validateToxiproxyProfile(
    opts.toxicType !== undefined ? opts.toxicType : 'latency',
    opts.attributes
  );
  const toxicName = validateSafeIdentifier(
    opts.toxicName !== undefined ? String(opts.toxicName) : `edgelord_${toxicType}_${seed >>> 0}`,
    'toxicName'
  );

  const stream = String(opts.stream || 'downstream').trim().toLowerCase();
  if (!ALLOWED_TOXIC_STREAMS.has(stream)) {
    throw new Error(`Invalid toxiproxy stream "${stream}": expected downstream or upstream`);
  }

  const toxicity = opts.toxicity !== undefined ? Number(opts.toxicity) : 1;
  if (!Number.isFinite(toxicity) || toxicity < 0 || toxicity > 1) {
    throw new Error('Invalid toxiproxy toxicity: expected finite number in [0, 1]');
  }

  const timeoutMs = Math.max(1000, Math.min(120000, Math.floor(Number(opts.timeoutMs) || 15000)));
  const logOpts = resolveRawLogOptions(id, opts, cwd);

  const attrArgs = [];
  for (const [k, v] of Object.entries(attributes)) {
    attrArgs.push('-a', `${k}=${v}`);
  }

  const createProxyArgs = [
    '-h', adminTarget.url,
    'create',
    '--listen', listenTarget.hostPort,
    '--upstream', upstreamTarget.hostPort,
    proxyName,
  ];
  const addToxicArgs = [
    '-h', adminTarget.url,
    'toxic', 'add',
    '-t', toxicType,
    '-n', toxicName,
    '--toxicity', String(toxicity),
    stream === 'upstream' ? '--upstream' : '--downstream',
    ...attrArgs,
    proxyName,
  ];
  const removeToxicArgs = [
    '-h', adminTarget.url,
    'toxic', 'remove',
    '-n', toxicName,
    proxyName,
  ];
  const deleteProxyArgs = [
    '-h', adminTarget.url,
    'delete',
    proxyName,
  ];

  const probe = await probeBinary('toxiproxy-cli', ['--version'], { cwd, env: opts.env });

  if (opts.dryRun === true) {
    const displayAdminUrl = formatSafeLoopbackDisplayUrl(adminTarget);
    const plan = {
      command: 'toxiproxy-cli',
      shell: false,
      adminUrl: adminTarget.origin,
      listenAddr: listenTarget.hostPort,
      upstreamAddr: upstreamTarget.hostPort,
      proxyName,
      toxicType,
      toxicName,
      stream,
      toxicity,
      attributes,
      steps: {
        createProxy: ['-h', displayAdminUrl, ...createProxyArgs.slice(2)],
        addToxic: ['-h', displayAdminUrl, ...addToxicArgs.slice(2)],
        removeToxic: ['-h', displayAdminUrl, ...removeToxicArgs.slice(2)],
        deleteProxy: ['-h', displayAdminUrl, ...deleteProxyArgs.slice(2)],
      },
    };
    const rawReport = {
      id,
      kind: 'toxiproxy-fault',
      seed,
      status: 'dry-run',
      tool: 'toxiproxy-cli',
      toolAvailable: probe.available,
      toolVersion: probe.version,
      installHint: INSTALL_HINTS.toxiproxy,
      vectorsFired: 0,
      faults: 0,
      blockedByShield: 0,
      minimalReproducers: [],
      plan,
    };
    return finalizeBoundedSummary(
      rawReport,
      {
        dryRun: true,
        toolAvailable: probe.available,
        ...(probe.version ? { toolVersion: probe.version } : {}),
        plan,
      },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  }

  if (!probe.available) {
    const rawReport = {
      id,
      kind: 'toxiproxy-fault',
      seed,
      status: 'tool-missing',
      tool: 'toxiproxy-cli',
      installHint: INSTALL_HINTS.toxiproxy,
      reason: probe.reason || 'toxiproxy-cli binary not found on PATH',
      vectorsFired: 0,
      faults: 0,
      blockedByShield: 0,
      minimalReproducers: [],
    };
    return finalizeBoundedSummary(
      rawReport,
      { toolAvailable: false },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  }

  await verifyLoopbackNoExternalRedirect(adminTarget.url, {
    method: 'GET',
    timeoutMs: Math.min(timeoutMs, 2500),
    allowUnreachable: true,
  });

  const trace = [];
  const minimalReproducers = [];
  let proxyCreatedByUs = false;
  let toxicAdded = false;
  let faults = 0;
  let probeResult = null;
  const cleanup = {
    attempted: false,
    toxicRemoved: false,
    proxyDeleted: false,
    errors: [],
  };

  try {
    const createRes = await runShellFree('toxiproxy-cli', createProxyArgs, { cwd, env: opts.env, timeoutMs });
    trace.push({ step: 'createProxy', exitCode: createRes.exitCode, timedOut: createRes.timedOut, elapsedMs: createRes.elapsedMs, stderr: createRes.stderr, stdout: createRes.stdout });
    if (createRes.exitCode === 0 && !createRes.error) {
      proxyCreatedByUs = true;
    } else if (!/already exists/i.test(`${createRes.stdout}\n${createRes.stderr}`)) {
      faults += 1;
      minimalReproducers.push({
        category: 'toxiproxy',
        vector: `create proxy ${proxyName} (${toxicType})`,
        error: sanitizeText(createRes.stderr || createRes.error || `exit ${createRes.exitCode}`, 180),
      });
    }

    if (faults === 0) {
      const addRes = await runShellFree('toxiproxy-cli', addToxicArgs, { cwd, env: opts.env, timeoutMs });
      trace.push({ step: 'addToxic', exitCode: addRes.exitCode, timedOut: addRes.timedOut, elapsedMs: addRes.elapsedMs, stderr: addRes.stderr, stdout: addRes.stdout });
      if (addRes.exitCode === 0 && !addRes.error) {
        toxicAdded = true;
      } else {
        faults += 1;
        minimalReproducers.push({
          category: 'toxiproxy',
          vector: `add toxic ${toxicType} (${JSON.stringify(attributes)})`,
          error: sanitizeText(addRes.stderr || addRes.error || `exit ${addRes.exitCode}`, 180),
        });
      }
    }

    if (toxicAdded && typeof opts.probeFn === 'function') {
      try {
        probeResult = await opts.probeFn({
          proxyName,
          toxicName,
          toxicType,
          attributes,
          listenAddr: listenTarget.hostPort,
          upstreamAddr: upstreamTarget.hostPort,
          adminUrl: adminTarget.url,
        });
        if (probeResult && typeof probeResult === 'object' && probeResult.fault === true) {
          faults += 1;
          minimalReproducers.push({
            category: 'toxiproxy',
            vector: `${toxicType} ${JSON.stringify(attributes)}`,
            error: sanitizeText(String(probeResult.reason || probeResult.error || 'probe reported fault'), 180),
          });
        }
      } catch (err) {
        faults += 1;
        minimalReproducers.push({
          category: 'toxiproxy',
          vector: `${toxicType} ${JSON.stringify(attributes)}`,
          error: sanitizeText(String((err && err.message) || err), 180),
        });
      }
    }
  } finally {
    if (toxicAdded || proxyCreatedByUs) {
      cleanup.attempted = true;
    }
    if (toxicAdded) {
      const remRes = await runShellFree('toxiproxy-cli', removeToxicArgs, { cwd, env: opts.env, timeoutMs });
      trace.push({ step: 'removeToxic', exitCode: remRes.exitCode, elapsedMs: remRes.elapsedMs, stderr: remRes.stderr, stdout: remRes.stdout });
      if (remRes.exitCode === 0 && !remRes.error) {
        cleanup.toxicRemoved = true;
      } else {
        cleanup.errors.push(sanitizeText(remRes.stderr || remRes.error || `remove exit ${remRes.exitCode}`, 120));
      }
    }
    if (proxyCreatedByUs && opts.keepProxy !== true) {
      const delRes = await runShellFree('toxiproxy-cli', deleteProxyArgs, { cwd, env: opts.env, timeoutMs });
      trace.push({ step: 'deleteProxy', exitCode: delRes.exitCode, elapsedMs: delRes.elapsedMs, stderr: delRes.stderr, stdout: delRes.stdout });
      if (delRes.exitCode === 0 && !delRes.error) {
        cleanup.proxyDeleted = true;
      } else {
        cleanup.errors.push(sanitizeText(delRes.stderr || delRes.error || `delete exit ${delRes.exitCode}`, 120));
      }
    }
  }

  if (cleanup.errors.length > 0) {
    faults += 1;
    minimalReproducers.push({
      category: 'toxiproxy-cleanup',
      vector: `${toxicType} cleanup`,
      error: cleanup.errors.join('; '),
    });
  }

  const anyTimedOut = trace.some((t) => Boolean(t.timedOut));
  const vectorsFired = Math.max(1, faults);
  const status = faults > 0 ? 'FAULT' : 'BULLETPROOF';
  const rawReport = {
    id,
    kind: 'toxiproxy-fault',
    seed,
    status,
    tool: 'toxiproxy-cli',
    toolVersion: probe.version,
    vectorsFired,
    faults,
    blockedByShield: Math.max(0, vectorsFired - faults),
    minimalReproducers,
    timedOut: anyTimedOut,
    toxic: {
      proxyName,
      toxicType,
      toxicName,
      stream,
      toxicity,
      attributes,
    },
    cleanup,
    probeResult,
    trace,
  };

  return finalizeBoundedSummary(
    rawReport,
    {
      toolAvailable: true,
      ...(probe.version ? { toolVersion: probe.version } : {}),
      timedOut: anyTimedOut,
      cleanup,
    },
    { ...logOpts, maxBytes: opts.maxBytes }
  );
}

function buildK6Script(method, targetUrl, rps, durationSec) {
  const preAllocatedVUs = Math.max(1, Math.min(200, Math.ceil(rps)));
  const maxVUs = Math.max(preAllocatedVUs, Math.min(500, preAllocatedVUs * 2));
  return [
    "import http from 'k6/http';",
    "import { check } from 'k6';",
    '',
    'export const options = {',
    '  maxRedirects: 0,',
    '  scenarios: {',
    '    loopback_spike: {',
    "      executor: 'constant-arrival-rate',",
    `      rate: ${rps},`,
    "      timeUnit: '1s',",
    `      duration: '${durationSec}s',`,
    `      preAllocatedVUs: ${preAllocatedVUs},`,
    `      maxVUs: ${maxVUs},`,
    '    },',
    '  },',
    '};',
    '',
    'export default function () {',
    `  const res = http.request(${JSON.stringify(method)}, ${JSON.stringify(targetUrl)}, null, { redirects: 0 });`,
    '  check(res, { "status < 500": (r) => r.status > 0 && r.status < 500 });',
    '}',
    '',
  ].join('\n');
}

function summarizeK6Metrics(rawJson) {
  if (!rawJson || typeof rawJson !== 'object' || !rawJson.metrics) return null;
  const m = rawJson.metrics;
  const reqs = m.http_reqs && m.http_reqs.values ? m.http_reqs.values : (m.http_reqs || {});
  const failed = m.http_req_failed && m.http_req_failed.values ? m.http_req_failed.values : (m.http_req_failed || {});
  const dur = m.http_req_duration && m.http_req_duration.values ? m.http_req_duration.values : (m.http_req_duration || {});
  return {
    requests: Number(reqs.count) || 0,
    rpsActual: Number(reqs.rate) || 0,
    failedRate: Number(failed.rate ?? failed.value ?? 0) || 0,
    p50Ms: Number(dur['med'] ?? dur['p(50)'] ?? 0) || 0,
    p95Ms: Number(dur['p(95)'] ?? 0) || 0,
    p99Ms: Number(dur['p(99)'] ?? 0) || 0,
    maxMs: Number(dur.max ?? 0) || 0,
  };
}

function summarizeVegetaMetrics(rawJson) {
  if (!rawJson || typeof rawJson !== 'object') return null;
  const lat = rawJson.latencies && typeof rawJson.latencies === 'object' ? rawJson.latencies : {};
  const nsToMs = (ns) => (Number.isFinite(Number(ns)) ? Math.round((Number(ns) / 1e6) * 100) / 100 : 0);
  const safeStatusCodes = {};
  if (rawJson.status_codes && typeof rawJson.status_codes === 'object' && !Array.isArray(rawJson.status_codes)) {
    for (const [codeKey, countVal] of Object.entries(rawJson.status_codes)) {
      if (/^\d{1,4}$/.test(codeKey)) {
        safeStatusCodes[codeKey] = Math.max(0, Math.floor(Number(countVal) || 0));
      }
    }
  }
  return {
    requests: Number(rawJson.requests) || 0,
    rpsActual: Number(rawJson.rate) || 0,
    throughput: Number(rawJson.throughput) || 0,
    successRate: Number(rawJson.success) || 0,
    p50Ms: nsToMs(lat['50th']),
    p95Ms: nsToMs(lat['95th']),
    p99Ms: nsToMs(lat['99th']),
    maxMs: nsToMs(lat.max),
    statusCodes: safeStatusCodes,
    errorCount: Array.isArray(rawJson.errors) ? rawJson.errors.length : 0,
  };
}

/**
 * Loopback-only local load spike adapter for `k6` and `vegeta`.
 * Enforces assertLoopbackTarget, shell: false, scrubbed env, <= 8 KiB summary,
 * and writes full raw metrics under .local/edgelord/.
 *
 * @param {{
 *   tool?: 'k6'|'vegeta',
 *   targetUrl?: string,
 *   url?: string,
 *   rps?: number,
 *   durationSec?: number,
 *   duration?: number,
 *   method?: string,
 *   timeoutMs?: number,
 *   outDir?: string,
 *   outPath?: string,
 *   out?: string,
 *   dryRun?: boolean,
 *   seed?: number|string,
 *   cwd?: string,
 *   env?: Record<string, string>,
 *   writeRawLog?: boolean,
 *   maxBytes?: number,
 * }} [options]
 */
async function runLocalLoadSpike(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const cwd = path.resolve(opts.cwd || process.cwd());
  const id = resolveAdapterRunId(opts.id, 'load');
  const seed = normalizeSeed(opts.seed);

  const tool = String(opts.tool || 'k6').trim().toLowerCase();
  if (!ALLOWED_LOAD_TOOLS.has(tool)) {
    throw new Error(`Unsupported load tool "${tool}": expected k6 or vegeta`);
  }

  const targetInput = opts.targetUrl !== undefined ? opts.targetUrl : opts.url;
  const target = assertLoopbackTarget(targetInput, { label: 'targetUrl', requireUrl: true });

  const rps = Math.max(1, Math.min(10000, Math.floor(Number(opts.rps) || 25)));
  const durationInput = opts.durationSec !== undefined ? opts.durationSec : opts.duration;
  const durationSec = Math.max(1, Math.min(300, Math.floor(Number(durationInput) || 5)));

  const method = String(opts.method || 'GET').trim().toUpperCase();
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new Error(`Unsupported HTTP method "${method}"`);
  }

  const timeoutMs = Math.max(
    1000,
    Math.min(600000, Math.floor(Number(opts.timeoutMs) || (durationSec + 20) * 1000))
  );
  const logOpts = resolveRawLogOptions(id, opts, cwd);

  const versionArgs = tool === 'k6' ? ['version'] : ['-version'];
  const probe = await probeBinary(tool, versionArgs, { cwd, env: opts.env });
  const installHint = INSTALL_HINTS[tool];
  const displayTargetUrl = formatSafeLoopbackDisplayUrl(target);

  if (opts.dryRun === true) {
    const plan = tool === 'k6'
      ? {
        command: 'k6',
        args: ['run', '--no-color', '--summary-export', '<ephemeral-k6-summary.json>', '<ephemeral-k6-script.js>'],
        shell: false,
        maxRedirects: 0,
        target: target.origin,
        method,
        rps,
        durationSec,
        timeoutMs,
      }
      : {
        command: 'vegeta',
        args: ['attack', '-rate', `${rps}/s`, '-duration', `${durationSec}s`, '-redirects', '-1', '-output', '<ephemeral-vegeta.bin>'],
        reportArgs: ['report', '-type=json', '<ephemeral-vegeta.bin>'],
        stdinTarget: `${method} ${displayTargetUrl}`,
        shell: false,
        maxRedirects: 0,
        target: target.origin,
        method,
        rps,
        durationSec,
        timeoutMs,
      };

    const rawReport = {
      id,
      kind: 'local-load-spike',
      seed,
      status: 'dry-run',
      tool,
      toolAvailable: probe.available,
      toolVersion: probe.version,
      installHint,
      vectorsFired: 0,
      faults: 0,
      blockedByShield: 0,
      minimalReproducers: [],
      plan,
    };

    return finalizeBoundedSummary(
      rawReport,
      {
        dryRun: true,
        toolAvailable: probe.available,
        ...(probe.version ? { toolVersion: probe.version } : {}),
        plan,
      },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  }

  if (!probe.available) {
    const rawReport = {
      id,
      kind: 'local-load-spike',
      seed,
      status: 'tool-missing',
      tool,
      installHint,
      reason: probe.reason || `${tool} binary not found on PATH`,
      vectorsFired: 0,
      faults: 0,
      blockedByShield: 0,
      minimalReproducers: [],
    };
    return finalizeBoundedSummary(
      rawReport,
      { toolAvailable: false },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  }

  // Preflight loopback target to refuse 3xx redirects escaping loopback (e.g., 169.254.169.254).
  await verifyLoopbackNoExternalRedirect(target.url, {
    method,
    timeoutMs: Math.min(timeoutMs, 2500),
    allowUnreachable: true,
  });

  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edgelord-load-'));
  try {
    let execRes;
    let rawMetrics = null;
    let compactMetrics = null;
    let faults = 0;
    let vectorsFired = 0;
    const minimalReproducers = [];

    if (tool === 'k6') {
      const scriptPath = path.join(sandboxDir, 'spike.js');
      const summaryExportPath = path.join(sandboxDir, 'k6-summary.json');
      writeAtomicNoFollow(scriptPath, buildK6Script(method, target.url, rps, durationSec), 'k6 script', 0o600, sandboxDir);

      execRes = await runShellFree(
        'k6',
        ['run', '--no-color', '--summary-export', summaryExportPath, scriptPath],
        { cwd, env: opts.env, timeoutMs }
      );

      if (fs.existsSync(summaryExportPath)) {
        try {
          rawMetrics = JSON.parse(readRegularFileBounded(summaryExportPath, MAX_REPORT_BYTES, 'k6 summary', sandboxDir));
          compactMetrics = summarizeK6Metrics(rawMetrics);
        } catch {
          rawMetrics = null;
        }
      }

      vectorsFired = (compactMetrics && compactMetrics.requests) || rps * durationSec;
      const failedRate = compactMetrics ? compactMetrics.failedRate : 0;
      if (execRes.exitCode !== 0 || execRes.error || execRes.timedOut || failedRate > 0) {
        faults = Math.max(1, Math.round(vectorsFired * failedRate));
        for (const line of extractFailureLines(execRes.stdout, execRes.stderr, 6)) {
          minimalReproducers.push({ category: 'load-k6', vector: line });
        }
        if (minimalReproducers.length === 0) {
          minimalReproducers.push({
            category: 'load-k6',
            vector: `k6 load spike failed (exit=${execRes.exitCode}, failedRate=${failedRate})`,
          });
        }
      }
    } else {
      const attackBinPath = path.join(sandboxDir, 'attack.bin');
      execRes = await runShellFree(
        'vegeta',
        ['attack', '-rate', `${rps}/s`, '-duration', `${durationSec}s`, '-redirects', '-1', '-output', attackBinPath],
        {
          cwd,
          env: opts.env,
          timeoutMs,
          input: `${method} ${target.url}\n`,
        }
      );

      let reportRes = null;
      if (fs.existsSync(attackBinPath)) {
        reportRes = await runShellFree('vegeta', ['report', '-type=json', attackBinPath], {
          cwd,
          env: opts.env,
          timeoutMs: 15000,
        });
        if (reportRes.exitCode === 0 && reportRes.stdout.trim()) {
          try {
            rawMetrics = JSON.parse(reportRes.stdout);
            compactMetrics = summarizeVegetaMetrics(rawMetrics);
          } catch {
            rawMetrics = null;
          }
        }
      }

      vectorsFired = (compactMetrics && compactMetrics.requests) || rps * durationSec;
      const hasErrors = Boolean(
        execRes.exitCode !== 0 ||
        execRes.error ||
        execRes.timedOut ||
        (reportRes && reportRes.exitCode !== 0) ||
        (compactMetrics && (compactMetrics.errorCount > 0 || compactMetrics.successRate < 1))
      );

      if (hasErrors) {
        faults = Math.max(
          1,
          compactMetrics ? Math.max(compactMetrics.errorCount, Math.round(vectorsFired * (1 - compactMetrics.successRate))) : 1
        );
        if (rawMetrics && Array.isArray(rawMetrics.errors)) {
          for (const errLine of rawMetrics.errors.slice(0, 6)) {
            minimalReproducers.push({ category: 'load-vegeta', vector: sanitizeText(String(errLine), 200) });
          }
        }
        if (minimalReproducers.length === 0) {
          const combinedStderr = [execRes.stderr, reportRes && reportRes.stderr].filter(Boolean).join('\n');
          for (const line of extractFailureLines(execRes.stdout, combinedStderr, 6)) {
            minimalReproducers.push({ category: 'load-vegeta', vector: line });
          }
        }
        if (minimalReproducers.length === 0) {
          minimalReproducers.push({
            category: 'load-vegeta',
            vector: `vegeta load spike failed (attackExit=${execRes.exitCode}, reportExit=${reportRes ? reportRes.exitCode : 'n/a'})`,
          });
        }
      }
    }

    const status = faults > 0 ? 'FAULT' : 'BULLETPROOF';
    const rawReport = {
      id,
      kind: 'local-load-spike',
      seed,
      status,
      tool,
      toolVersion: probe.version,
      vectorsFired,
      faults,
      blockedByShield: Math.max(0, vectorsFired - faults),
      minimalReproducers,
      target: target.origin,
      method,
      rps,
      durationSec,
      exitCode: execRes.exitCode,
      timedOut: execRes.timedOut,
      elapsedMs: execRes.elapsedMs,
      metrics: compactMetrics,
      rawMetrics,
      stdout: execRes.stdout,
      stderr: execRes.stderr,
    };

    return finalizeBoundedSummary(
      rawReport,
      {
        toolAvailable: true,
        ...(probe.version ? { toolVersion: probe.version } : {}),
        exitCode: execRes.exitCode,
        timedOut: execRes.timedOut,
        ...(compactMetrics ? { metrics: compactMetrics } : {}),
      },
      { ...logOpts, maxBytes: opts.maxBytes }
    );
  } finally {
    try {
      fs.rmSync(sandboxDir, { recursive: true, force: true });
    } catch { /* best-effort sandbox cleanup */ }
  }
}

module.exports = {
  MAX_SUMMARY_BYTES,
  ALLOWED_LOOPBACK_HOSTS,
  ALLOWED_LOAD_TOOLS,
  TOXIPROXY_PROFILES,
  INSTALL_HINTS,
  assertLoopbackTarget,
  verifyLoopbackNoExternalRedirect,
  runSchemathesisFuzz,
  runToxiproxyFault,
  runLocalLoadSpike,
};
