'use strict';
// Deterministic local Chaos & Hostile Reproducer Engine for EdgeLord (Ruckus Ron / Ronica).
// Pure Node >= 18 stdlib; zero external npm dependencies.
// Reuses lib/fs-safe.js, hooks/corpus.js, and hooks/campaign.js primitives to execute
// seeded payload fuzzing, delta-debugging fault minimization, concurrent race/retry storms,
// deterministic crash-recovery chaos, and bounded <= 8 KiB sanitized JSON summaries.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  assertNotProtectedOutputPath,
  readRegularBufferBounded,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  CATEGORIES,
  runHostileCampaign,
  runConcurrencyChaos,
} = require('../hooks/corpus');
const {
  sanitizeText,
  findSensitiveViolation,
  recordCampaign,
} = require('../hooks/campaign');
const {
  hasPathDlpViolation,
  findSecret,
  findSourceDlpViolation,
} = require('../hooks/guard');
const {
  DatasetError,
  getFuzzVectorsForSlice,
} = require('./datasets');
const {
  capToonPayload,
  parseOutputFormatFlag,
} = require('./toon-format');

const MAX_SUMMARY_BYTES = 8192;
const DEFAULT_SEED = 0x5eed1337;
const DEFAULT_SHRINK_STEPS = 128;
const MAX_SHRINK_STEPS = 4096;
const DEFAULT_DATASET_SAMPLE_LIMIT = 32;
const MAX_DATASET_SAMPLE_LIMIT = 256;
const MAX_REPRODUCER_PREVIEW_CHARS = 240;
const MAX_REPRODUCERS_IN_SUMMARY = 16;
const MAX_TOON_REPRODUCERS_IN_SUMMARY = 256;
const STALE_DEAD_PID = 999999999;
const SAFE_TARGET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

const DANGEROUS_ENV_EXACT = new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'RUSTC_WRAPPER',
  'RUSTC_WORKSPACE_WRAPPER',
]);

const CATEGORY_TO_RUNG = Object.freeze({
  proto: 1,
  path: 2,
  shell: 2,
  script: 2,
  sql: 2,
  idor: 3,
  race: 4,
  load: 4,
  prompt: 5,
  external: 2,
  custom: 2,
  seclists: 2,
  'payloads-all-the-things': 2,
  blns: 1,
  'unicode-confusables': 2,
  'owasp-asvs-v5': 2,
  'mitre-cwe-top25': 2,
});

function getCategoryRung(category) {
  return typeof category === 'string' && Object.prototype.hasOwnProperty.call(CATEGORY_TO_RUNG, category)
    ? CATEGORY_TO_RUNG[category]
    : 2;
}

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const PROTO_POLLUTION_SENTINELS = ['admin', 'isAdmin', 'role', 'polluted', 'authBypass'];

function snapshotObjectPrototype() {
  const names = Object.getOwnPropertyNames(Object.prototype);
  const descriptors = new Map();
  for (const name of names) {
    descriptors.set(name, Object.getOwnPropertyDescriptor(Object.prototype, name));
  }
  return descriptors;
}

function detectAndScrubProtoPollution(baseline = null) {
  const pollutedKeys = [];
  if (baseline instanceof Map) {
    const currentNames = Object.getOwnPropertyNames(Object.prototype);
    for (const key of currentNames) {
      if (!baseline.has(key)) {
        pollutedKeys.push(key);
        try {
          delete Object.prototype[key];
        } catch { /* ignore non-configurable */ }
      }
    }
    for (const [key, origDesc] of baseline.entries()) {
      const curDesc = Object.getOwnPropertyDescriptor(Object.prototype, key);
      const changed =
        !curDesc ||
        curDesc.value !== origDesc.value ||
        curDesc.get !== origDesc.get ||
        curDesc.set !== origDesc.set;
      if (changed) {
        pollutedKeys.push(key);
        try {
          Object.defineProperty(Object.prototype, key, origDesc);
        } catch { /* ignore non-configurable */ }
      }
    }
    return pollutedKeys;
  }
  for (const key of PROTO_POLLUTION_SENTINELS) {
    if (Object.prototype.hasOwnProperty.call(Object.prototype, key)) {
      pollutedKeys.push(key);
      delete Object.prototype[key];
    }
  }
  return pollutedKeys;
}

/**
 * Strips execution-hijack and dynamic-linker environment variables before spawning child tools.
 * @param {Record<string, string|undefined>} [env]
 * @returns {Record<string, string>}
 */
function scrubChildEnv(env = process.env) {
  const source = env && typeof env === 'object' ? env : {};
  const cleaned = {};
  for (const [key, value] of Object.entries(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (value === undefined || value === null) continue;
    const upper = key.toUpperCase();
    if (DANGEROUS_ENV_EXACT.has(upper) || upper.startsWith('DYLD_')) continue;
    cleaned[key] = String(value);
  }
  return cleaned;
}

/**
 * Normalizes any numeric or string seed into a deterministic uint32.
 * @param {number|string|undefined|null} seed
 * @returns {number}
 */
function normalizeSeed(seed) {
  if (seed === undefined || seed === null || seed === '') return DEFAULT_SEED >>> 0;
  if (typeof seed === 'number' && Number.isFinite(seed)) {
    return (Math.trunc(seed) >>> 0);
  }
  const str = String(seed).trim();
  if (/^-?\d+$/.test(str)) {
    const parsed = Number(str);
    if (Number.isFinite(parsed)) return (Math.trunc(parsed) >>> 0);
  }
  // FNV-1a 32-bit hash for arbitrary string seeds.
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/**
 * Creates a deterministic Mulberry32 PRNG callable as rng() or via helper methods.
 * @param {number|string} [seed]
 */
function createSeededRng(seed = DEFAULT_SEED) {
  const initialSeed = normalizeSeed(seed);
  let state = initialSeed >>> 0;

  function uint32() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }

  function next() {
    return uint32() / 4294967296;
  }

  function int(min, max) {
    if (max === undefined) {
      const bound = Math.max(1, Math.floor(Number(min) || 1));
      return Math.floor(next() * bound);
    }
    const lo = Math.ceil(Number(min));
    const hi = Math.floor(Number(max));
    if (hi <= lo) return lo;
    return lo + Math.floor(next() * (hi - lo + 1));
  }

  function shuffle(items) {
    const arr = Array.isArray(items) ? [...items] : [];
    for (let i = arr.length - 1; i > 0; i--) {
      const j = Math.floor(next() * (i + 1));
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  function pick(items) {
    if (!Array.isArray(items) || items.length === 0) return undefined;
    return items[Math.floor(next() * items.length)];
  }

  next.seed = initialSeed;
  next.next = next;
  next.uint32 = uint32;
  next.int = int;
  next.shuffle = shuffle;
  next.pick = pick;
  return next;
}

function measurePayloadBytes(value) {
  if (typeof value === 'string') return Buffer.byteLength(value, 'utf8');
  if (Buffer.isBuffer(value)) return value.length;
  try {
    return Buffer.byteLength(JSON.stringify(value) || '', 'utf8');
  } catch {
    return Buffer.byteLength(String(value), 'utf8');
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value) && !Buffer.isBuffer(value);
}

function buildObjectFromKeys(source, keys) {
  const out = {};
  for (const key of keys) {
    Object.defineProperty(out, key, {
      value: source[key],
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function cloneWithKeyValue(source, targetKey, newValue) {
  const out = {};
  for (const key of Object.keys(source)) {
    Object.defineProperty(out, key, {
      value: key === targetKey ? newValue : source[key],
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function computeChunks(length, n) {
  const chunks = [];
  const base = Math.floor(length / n);
  const rem = length % n;
  let offset = 0;
  for (let i = 0; i < n; i++) {
    const size = base + (i < rem ? 1 : 0);
    if (size > 0) {
      chunks.push([offset, offset + size]);
      offset += size;
    }
  }
  return chunks;
}

function isThenable(value) {
  return Boolean(value) && (typeof value === 'object' || typeof value === 'function') && typeof value.then === 'function';
}

function safeEvalSync(predicateFn, candidate, throwIsFault) {
  try {
    return Boolean(predicateFn(candidate));
  } catch {
    return Boolean(throwIsFault);
  }
}

async function safeEvalAsync(predicateFn, candidate, throwIsFault) {
  try {
    return Boolean(await predicateFn(candidate));
  } catch {
    return Boolean(throwIsFault);
  }
}

/**
 * Bounded deterministic delta-debugging (ddmin) minimizer for string, JSON-string, array, or plain-object faults.
 * Runs synchronously when predicateFn is synchronous, or returns a Promise when predicateFn returns a thenable.
 *
 * @param {string|Array|Object} failingInput
 * @param {(candidate: any) => boolean|Promise<boolean>} predicateFn
 * @param {{ maxSteps?: number, throwIsFault?: boolean }} [options]
 */
function shrinkFaultInput(failingInput, predicateFn, options = {}) {
  if (typeof predicateFn !== 'function') {
    throw new TypeError('shrinkFaultInput requires a predicateFn function');
  }
  const maxSteps = Math.max(
    1,
    Math.min(MAX_SHRINK_STEPS, Math.floor(Number(options.maxSteps) || DEFAULT_SHRINK_STEPS))
  );
  const throwIsFault = options.throwIsFault === true;
  const originalSize = measurePayloadBytes(failingInput);

  let initialResult;
  try {
    initialResult = predicateFn(failingInput);
  } catch {
    initialResult = throwIsFault;
  }

  if (isThenable(initialResult)) {
    return shrinkFaultInputAsync(failingInput, predicateFn, { maxSteps, throwIsFault, originalSize, initialPromise: initialResult });
  }

  let steps = 1;
  if (!initialResult) {
    return {
      minimized: failingInput,
      originalSize,
      minimizedSize: originalSize,
      steps,
      maxSteps,
      shrunk: false,
      verified: false,
    };
  }

  const test = (candidate) => {
    if (steps >= maxSteps) return false;
    steps += 1;
    return safeEvalSync(predicateFn, candidate, throwIsFault);
  };

  const trimStringBoundsSync = (str, checkFn) => {
    let current = str;
    // Fast 1-step check before O(log N) binary prefix trim.
    if (current.length > 1 && steps < maxSteps && checkFn(current.slice(1))) {
      current = current.slice(1);
      let lo = 0;
      let hi = current.length;
      while (lo < hi && steps < maxSteps) {
        const mid = (lo + hi + 1) >> 1;
        if (mid === 0) break;
        if (checkFn(current.slice(mid))) {
          lo = mid;
        } else {
          hi = mid - 1;
        }
      }
      if (lo > 0) current = current.slice(lo);
    }

    // Fast 1-step check before O(log N) binary suffix trim.
    if (current.length > 1 && steps < maxSteps && checkFn(current.slice(0, -1))) {
      current = current.slice(0, -1);
      let lo = 0;
      let hi = current.length;
      while (lo < hi && steps < maxSteps) {
        const mid = (lo + hi) >> 1;
        if (mid === current.length) break;
        if (checkFn(current.slice(0, mid))) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }
      if (hi < current.length) current = current.slice(0, hi);
    }
    return current;
  };

  const shrinkStringSync = (input) => {
    let current = input;
    if (current.length === 0) return current;
    if (test('')) return '';

    // If the string is valid JSON object/array, try fast structural key/element shrinking first.
    const trimmed = current.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      let parsed = null;
      try {
        parsed = JSON.parse(current);
      } catch {
        parsed = null;
      }
      if (parsed !== null && typeof parsed === 'object') {
        shrinkStructuredSync(parsed, (candObj) => {
          let serialized;
          try {
            serialized = JSON.stringify(candObj);
          } catch {
            return false;
          }
          if (typeof serialized !== 'string' || serialized.length >= current.length) return false;
          if (test(serialized)) {
            current = serialized;
            return true;
          }
          return false;
        });
      }
    }

    current = trimStringBoundsSync(current, test);

    // Standard ddmin over remaining interior chunks.
    let n = 2;
    while (steps < maxSteps && current.length > 1) {
      const chunks = computeChunks(current.length, n);
      let reduced = false;

      // Phase A: try keeping a single chunk.
      for (const [start, end] of chunks) {
        if (steps >= maxSteps) break;
        const part = current.slice(start, end);
        if (part.length < current.length && test(part)) {
          current = part;
          n = 2;
          reduced = true;
          break;
        }
      }
      if (reduced) continue;

      // Phase B: try removing a single chunk (complement).
      if (n > 2) {
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const complement = current.slice(0, start) + current.slice(end);
          if (complement.length < current.length && test(complement)) {
            current = complement;
            n = Math.max(n - 1, 2);
            reduced = true;
            break;
          }
        }
        if (reduced) continue;
      }

      if (n < current.length) {
        n = Math.min(current.length, n * 2);
      } else {
        break;
      }
    }
    return current;
  };

  const MAX_SHRINK_DEPTH = 16;

  const shrinkStructuredSync = (value, customTest, depth = 0, seen = new WeakSet()) => {
    const check = customTest || test;
    if (depth >= MAX_SHRINK_DEPTH || value === null || typeof value !== 'object') return value;
    if (seen.has(value)) return value;
    seen.add(value);
    try {
    if (Array.isArray(value)) {
      let current = [...value];
      if (current.length === 0) return current;
      if (check([])) return [];

      let n = 2;
      while (steps < maxSteps && current.length > 1) {
        const chunks = computeChunks(current.length, n);
        let reduced = false;
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const part = current.slice(start, end);
          if (part.length < current.length && check(part)) {
            current = part;
            n = 2;
            reduced = true;
            break;
          }
        }
        if (reduced) continue;

        if (n > 2) {
          for (const [start, end] of chunks) {
            if (steps >= maxSteps) break;
            const complement = current.slice(0, start).concat(current.slice(end));
            if (complement.length < current.length && check(complement)) {
              current = complement;
              n = Math.max(n - 1, 2);
              reduced = true;
              break;
            }
          }
          if (reduced) continue;
        }

        if (n < current.length) {
          n = Math.min(current.length, n * 2);
        } else {
          break;
        }
      }

      // Shrink remaining string/object/array elements within remaining step budget.
      for (let i = 0; i < current.length && steps < maxSteps; i++) {
        const elem = current[i];
        if (typeof elem === 'string' && elem.length > 0) {
          const shrunkElem = shrinkStringWithWrapperSync(elem, (candStr) => {
            const nextArr = [...current];
            nextArr[i] = candStr;
            return check(nextArr);
          });
          current[i] = shrunkElem;
        } else if (Array.isArray(elem) || isPlainObject(elem)) {
          current[i] = shrinkStructuredSync(elem, (candElem) => {
            const nextArr = [...current];
            nextArr[i] = candElem;
            return check(nextArr);
          }, depth + 1, seen);
        }
      }
      return current;
    }

    if (isPlainObject(value)) {
      let keys = Object.keys(value);
      let current = buildObjectFromKeys(value, keys);
      if (keys.length === 0) return current;
      if (check({})) return {};

      let n = 2;
      while (steps < maxSteps && keys.length > 1) {
        const chunks = computeChunks(keys.length, n);
        let reduced = false;
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const partKeys = keys.slice(start, end);
          if (partKeys.length < keys.length) {
            const candObj = buildObjectFromKeys(current, partKeys);
            if (check(candObj)) {
              keys = partKeys;
              current = candObj;
              n = 2;
              reduced = true;
              break;
            }
          }
        }
        if (reduced) continue;

        if (n > 2) {
          for (const [start, end] of chunks) {
            if (steps >= maxSteps) break;
            const compKeys = keys.slice(0, start).concat(keys.slice(end));
            if (compKeys.length < keys.length) {
              const candObj = buildObjectFromKeys(current, compKeys);
              if (check(candObj)) {
                keys = compKeys;
                current = candObj;
                n = Math.max(n - 1, 2);
                reduced = true;
                break;
              }
            }
          }
          if (reduced) continue;
        }

        if (n < keys.length) {
          n = Math.min(keys.length, n * 2);
        } else {
          break;
        }
      }

      for (const k of keys) {
        if (steps >= maxSteps) break;
        const val = current[k];
        if (typeof val === 'string' && val.length > 0) {
          const shrunkVal = shrinkStringWithWrapperSync(val, (candStr) => check(cloneWithKeyValue(current, k, candStr)));
          current = cloneWithKeyValue(current, k, shrunkVal);
        } else if (Array.isArray(val) || isPlainObject(val)) {
          const shrunkVal = shrinkStructuredSync(val, (candVal) => check(cloneWithKeyValue(current, k, candVal)), depth + 1, seen);
          current = cloneWithKeyValue(current, k, shrunkVal);
        }
      }
      return current;
    }

    return value;
    } finally {
      seen.delete(value);
    }
  };

  const shrinkStringWithWrapperSync = (str, wrapperCheck) => {
    let current = str;
    if (current.length === 0) return current;
    if (wrapperCheck('')) return '';
    current = trimStringBoundsSync(current, wrapperCheck);
    let n = 2;
    while (steps < maxSteps && current.length > 1) {
      const chunks = computeChunks(current.length, n);
      let reduced = false;
      for (const [start, end] of chunks) {
        if (steps >= maxSteps) break;
        const part = current.slice(start, end);
        if (part.length < current.length && wrapperCheck(part)) {
          current = part;
          n = 2;
          reduced = true;
          break;
        }
      }
      if (reduced) continue;
      if (n > 2) {
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const comp = current.slice(0, start) + current.slice(end);
          if (comp.length < current.length && wrapperCheck(comp)) {
            current = comp;
            n = Math.max(n - 1, 2);
            reduced = true;
            break;
          }
        }
        if (reduced) continue;
      }
      if (n < current.length) n = Math.min(current.length, n * 2);
      else break;
    }
    return current;
  };

  let minimized = failingInput;
  if (typeof failingInput === 'string') {
    minimized = shrinkStringSync(failingInput);
  } else if (Array.isArray(failingInput) || isPlainObject(failingInput)) {
    minimized = shrinkStructuredSync(failingInput);
  }

  const minimizedSize = measurePayloadBytes(minimized);
  return {
    minimized,
    originalSize,
    minimizedSize,
    steps,
    maxSteps,
    shrunk: minimizedSize < originalSize,
    verified: true,
  };
}

async function shrinkFaultInputAsync(failingInput, predicateFn, ctx) {
  const { maxSteps, throwIsFault, originalSize, initialPromise } = ctx;
  let steps = 1;
  let initialOk = false;
  try {
    initialOk = Boolean(await initialPromise);
  } catch {
    initialOk = Boolean(throwIsFault);
  }

  if (!initialOk) {
    return {
      minimized: failingInput,
      originalSize,
      minimizedSize: originalSize,
      steps,
      maxSteps,
      shrunk: false,
      verified: false,
    };
  }

  const test = async (candidate) => {
    if (steps >= maxSteps) return false;
    steps += 1;
    return safeEvalAsync(predicateFn, candidate, throwIsFault);
  };

  const trimStringBoundsAsync = async (str, checkFn) => {
    let current = str;
    if (current.length > 1 && steps < maxSteps && (await checkFn(current.slice(1)))) {
      current = current.slice(1);
      let lo = 0;
      let hi = current.length;
      while (lo < hi && steps < maxSteps) {
        const mid = (lo + hi + 1) >> 1;
        if (mid === 0) break;
        if (await checkFn(current.slice(mid))) {
          lo = mid;
        } else {
          hi = mid - 1;
        }
      }
      if (lo > 0) current = current.slice(lo);
    }
    if (current.length > 1 && steps < maxSteps && (await checkFn(current.slice(0, -1)))) {
      current = current.slice(0, -1);
      let lo = 0;
      let hi = current.length;
      while (lo < hi && steps < maxSteps) {
        const mid = (lo + hi) >> 1;
        if (mid === current.length) break;
        if (await checkFn(current.slice(0, mid))) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }
      if (hi < current.length) current = current.slice(0, hi);
    }
    return current;
  };

  const shrinkStringWithWrapper = async (str, wrapperCheck) => {
    let current = str;
    if (current.length === 0) return current;
    if (await wrapperCheck('')) return '';
    current = await trimStringBoundsAsync(current, wrapperCheck);
    let n = 2;
    while (steps < maxSteps && current.length > 1) {
      const chunks = computeChunks(current.length, n);
      let reduced = false;
      for (const [start, end] of chunks) {
        if (steps >= maxSteps) break;
        const part = current.slice(start, end);
        if (part.length < current.length && (await wrapperCheck(part))) {
          current = part;
          n = 2;
          reduced = true;
          break;
        }
      }
      if (reduced) continue;
      if (n > 2) {
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const comp = current.slice(0, start) + current.slice(end);
          if (comp.length < current.length && (await wrapperCheck(comp))) {
            current = comp;
            n = Math.max(n - 1, 2);
            reduced = true;
            break;
          }
        }
        if (reduced) continue;
      }
      if (n < current.length) n = Math.min(current.length, n * 2);
      else break;
    }
    return current;
  };

  const MAX_SHRINK_DEPTH_ASYNC = 16;

  const shrinkStructured = async (value, customTest, depth = 0, seen = new WeakSet()) => {
    const check = customTest || test;
    if (depth >= MAX_SHRINK_DEPTH_ASYNC || value === null || typeof value !== 'object') return value;
    if (seen.has(value)) return value;
    seen.add(value);
    try {
    if (Array.isArray(value)) {
      let current = [...value];
      if (current.length === 0) return current;
      if (await check([])) return [];

      let n = 2;
      while (steps < maxSteps && current.length > 1) {
        const chunks = computeChunks(current.length, n);
        let reduced = false;
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const part = current.slice(start, end);
          if (part.length < current.length && (await check(part))) {
            current = part;
            n = 2;
            reduced = true;
            break;
          }
        }
        if (reduced) continue;
        if (n > 2) {
          for (const [start, end] of chunks) {
            if (steps >= maxSteps) break;
            const comp = current.slice(0, start).concat(current.slice(end));
            if (comp.length < current.length && (await check(comp))) {
              current = comp;
              n = Math.max(n - 1, 2);
              reduced = true;
              break;
            }
          }
          if (reduced) continue;
        }
        if (n < current.length) n = Math.min(current.length, n * 2);
        else break;
      }

      for (let i = 0; i < current.length && steps < maxSteps; i++) {
        const elem = current[i];
        if (typeof elem === 'string' && elem.length > 0) {
          current[i] = await shrinkStringWithWrapper(elem, async (candStr) => {
            const nextArr = [...current];
            nextArr[i] = candStr;
            return check(nextArr);
          });
        } else if (Array.isArray(elem) || isPlainObject(elem)) {
          current[i] = await shrinkStructured(elem, async (candElem) => {
            const nextArr = [...current];
            nextArr[i] = candElem;
            return check(nextArr);
          }, depth + 1, seen);
        }
      }
      return current;
    }

    if (isPlainObject(value)) {
      let keys = Object.keys(value);
      let current = buildObjectFromKeys(value, keys);
      if (keys.length === 0) return current;
      if (await check({})) return {};

      let n = 2;
      while (steps < maxSteps && keys.length > 1) {
        const chunks = computeChunks(keys.length, n);
        let reduced = false;
        for (const [start, end] of chunks) {
          if (steps >= maxSteps) break;
          const partKeys = keys.slice(start, end);
          if (partKeys.length < keys.length) {
            const candObj = buildObjectFromKeys(current, partKeys);
            if (await check(candObj)) {
              keys = partKeys;
              current = candObj;
              n = 2;
              reduced = true;
              break;
            }
          }
        }
        if (reduced) continue;
        if (n > 2) {
          for (const [start, end] of chunks) {
            if (steps >= maxSteps) break;
            const compKeys = keys.slice(0, start).concat(keys.slice(end));
            if (compKeys.length < keys.length) {
              const candObj = buildObjectFromKeys(current, compKeys);
              if (await check(candObj)) {
                keys = compKeys;
                current = candObj;
                n = Math.max(n - 1, 2);
                reduced = true;
                break;
              }
            }
          }
          if (reduced) continue;
        }
        if (n < keys.length) n = Math.min(keys.length, n * 2);
        else break;
      }

      for (const k of keys) {
        if (steps >= maxSteps) break;
        const val = current[k];
        if (typeof val === 'string' && val.length > 0) {
          const shrunkVal = await shrinkStringWithWrapper(val, async (candStr) =>
            check(cloneWithKeyValue(current, k, candStr))
          );
          current = cloneWithKeyValue(current, k, shrunkVal);
        } else if (Array.isArray(val) || isPlainObject(val)) {
          const shrunkVal = await shrinkStructured(val, async (candVal) =>
            check(cloneWithKeyValue(current, k, candVal)),
            depth + 1,
            seen
          );
          current = cloneWithKeyValue(current, k, shrunkVal);
        }
      }
      return current;
    }

    return value;
    } finally {
      seen.delete(value);
    }
  };

  let minimized = failingInput;
  if (typeof failingInput === 'string') {
    let current = failingInput;
    const trimmed = current.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      let parsed = null;
      try {
        parsed = JSON.parse(current);
      } catch {
        parsed = null;
      }
      if (parsed !== null && typeof parsed === 'object') {
        await shrinkStructured(parsed, async (candObj) => {
          let serialized;
          try {
            serialized = JSON.stringify(candObj);
          } catch {
            return false;
          }
          if (typeof serialized !== 'string' || serialized.length >= current.length) return false;
          if (await test(serialized)) {
            current = serialized;
            return true;
          }
          return false;
        });
      }
    }
    minimized = await shrinkStringWithWrapper(current, test);
  } else if (Array.isArray(failingInput) || isPlainObject(failingInput)) {
    minimized = await shrinkStructured(failingInput);
  }

  const minimizedSize = measurePayloadBytes(minimized);
  return {
    minimized,
    originalSize,
    minimizedSize,
    steps,
    maxSteps,
    shrunk: minimizedSize < originalSize,
    verified: true,
  };
}

function generateRunId(prefix = 'el') {
  const safePrefix = String(prefix || 'el').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 16) || 'el';
  const ts = new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
  const rand = crypto.randomBytes(4).toString('hex');
  return `${safePrefix}-${ts}-${rand}`;
}

function createBarrier(expectedParticipants, timeoutMs = 2000) {
  let arrived = 0;
  let departed = 0;
  let released = false;
  let resolveGate;
  const gate = new Promise((resolve) => {
    resolveGate = resolve;
  });

  const release = () => {
    if (released) return;
    released = true;
    if (timer) clearTimeout(timer);
    resolveGate();
  };

  const timer = setTimeout(release, Math.max(50, Math.min(30000, Number(timeoutMs) || 2000)));
  if (typeof timer.unref === 'function') timer.unref();

  const checkRelease = () => {
    if (arrived + departed >= expectedParticipants) {
      setImmediate(release);
    }
  };

  return {
    wait() {
      if (released) return Promise.resolve();
      arrived += 1;
      checkRelease();
      return gate;
    },
    abandon() {
      if (released) return;
      departed += 1;
      checkRelease();
    },
  };
}

function defaultAtomicRaceTask(workerIndex, ctx) {
  const targetPath = path.join(ctx.sandboxDir, 'state.json');
  const payload = JSON.stringify({
    worker: workerIndex,
    attempt: ctx.attempt,
    idempotencyKey: ctx.idempotencyKey,
    ok: true,
  }) + '\n';
  writeAtomicNoFollow(targetPath, payload, 'race self-check state', 0o600, ctx.sandboxDir);
  const raw = readRegularFileBounded(targetPath, 65536, 'race self-check state', ctx.sandboxDir);
  const parsed = JSON.parse(raw);
  if (!parsed || parsed.ok !== true) {
    throw new Error('Corrupted state read after atomic write');
  }
  return { worker: workerIndex, attempt: ctx.attempt, ok: true };
}

function defaultAtomicRaceInvariant({ sandboxDir }) {
  const targetPath = path.join(sandboxDir, 'state.json');
  const raw = readRegularFileBounded(targetPath, 65536, 'race self-check state', sandboxDir);
  const parsed = JSON.parse(raw);
  if (!parsed || parsed.ok !== true) {
    return { ok: false, reason: 'Final state.json failed atomic integrity check' };
  }
  const leftovers = fs.readdirSync(sandboxDir).filter((name) => name.endsWith('.tmp'));
  if (leftovers.length > 0) {
    return { ok: false, reason: `Orphaned temp files remained: ${leftovers.join(', ')}` };
  }
  return { ok: true };
}

/**
 * Wraps hooks/corpus.js runConcurrencyChaos with configurable concurrency,
 * retry-storm amplification (default retries: 3), TOCTOU barrier timing,
 * and isolated os.tmpdir() sandboxes.
 *
 * @param {object} [options]
 */
async function runRaceStorm(options = {}) {
  const opts = typeof options === 'function' ? { taskFn: options } : (options || {});
  const startedAt = Date.now();
  const id = opts.id || generateRunId('race');
  const seed = normalizeSeed(opts.seed);
  const concurrency = Math.max(1, Math.min(500, Math.floor(Number(opts.concurrency) || 12)));
  const retries = Math.max(1, Math.min(20, Math.floor(Number(opts.retries) || 3)));
  const toctouJitterMs = Math.max(0, Math.min(50, Math.floor(Number(opts.toctouJitterMs) || 0)));
  const barrierTimeoutMs = Math.max(50, Math.min(30000, Math.floor(Number(opts.barrierTimeoutMs) || 2000)));
  const usingDefault = typeof opts.taskFn !== 'function' && typeof opts.fn !== 'function';
  const taskFn = opts.taskFn || opts.fn || defaultAtomicRaceTask;
  const invariantFn = opts.invariantFn || opts.invariant || opts.checkInvariant || (usingDefault ? defaultAtomicRaceInvariant : null);

  const waveBarriers = Array.from({ length: retries }, () => createBarrier(concurrency, barrierTimeoutMs));
  const innerBarriers = Array.from({ length: retries }, () => createBarrier(concurrency, barrierTimeoutMs));
  const attemptErrors = [];
  const attemptValues = [];
  let attemptsFulfilled = 0;
  let attemptsRejected = 0;

  const wrappedTask = async (workerIndex, chaosCtx) => {
    const workerRng = createSeededRng((seed ^ Math.imul(workerIndex + 1, 2654435761)) >>> 0);
    const idempotencyKey = `race-w${workerIndex}`;
    const workerResults = [];
    let workerFailed = false;

    for (let wave = 0; wave < retries; wave++) {
      await waveBarriers[wave].wait();
      if (toctouJitterMs > 0) {
        const jitter = workerRng.int(0, toctouJitterMs);
        if (jitter > 0) {
          await new Promise((r) => setTimeout(r, jitter));
        }
      }

      let innerWaited = false;
      const ctx = {
        sandboxDir: chaosCtx.sandboxDir,
        concurrency,
        retries,
        attempt: wave + 1,
        retryWave: wave + 1,
        workerIndex,
        idempotencyKey,
        invocationId: `w${workerIndex}-a${wave + 1}`,
        rng: workerRng,
        barrier: async () => {
          innerWaited = true;
          await innerBarriers[wave].wait();
        },
      };

      try {
        const res = await taskFn(workerIndex, ctx);
        if (!innerWaited) innerBarriers[wave].abandon();
        attemptsFulfilled += 1;
        workerResults.push(res);
        attemptValues.push({ workerIndex, attempt: wave + 1, value: res });
      } catch (err) {
        if (!innerWaited) innerBarriers[wave].abandon();
        attemptsRejected += 1;
        workerFailed = true;
        attemptErrors.push({
          workerIndex,
          attempt: wave + 1,
          error: String((err && err.message) || err || 'rejected'),
        });
        if (opts.stopWorkerOnError) {
          for (let rem = wave + 1; rem < retries; rem++) {
            waveBarriers[rem].abandon();
            innerBarriers[rem].abandon();
          }
          throw err;
        }
      }
    }

    if (workerFailed && !opts.allowRejections) {
      const firstErr = attemptErrors.find((e) => e.workerIndex === workerIndex);
      throw new Error(firstErr ? firstErr.error : 'Race worker failed');
    }
    return workerResults;
  };

  const totalInvocations = concurrency * retries;
  const wrappedInvariant = invariantFn
    ? async (chaosSummary) => invariantFn({
      ...chaosSummary,
      retries,
      totalInvocations,
      uniqueWorkers: concurrency,
      attemptsFulfilled,
      attemptsRejected,
      attemptErrors,
      attemptValues,
    })
    : undefined;

  const chaosResult = await runConcurrencyChaos({
    concurrency,
    taskFn: wrappedTask,
    invariantFn: wrappedInvariant,
    allowRejections: Boolean(opts.allowRejections),
    keepSandbox: Boolean(opts.keepSandbox),
  });

  const faultMessages = [];
  if (!chaosResult.invariantPassed && chaosResult.invariantError) {
    faultMessages.push(`invariant: ${chaosResult.invariantError}`);
  }
  for (const ae of attemptErrors.slice(0, MAX_REPRODUCERS_IN_SUMMARY)) {
    faultMessages.push(`worker=${ae.workerIndex} attempt=${ae.attempt}: ${ae.error}`);
  }

  const corrupted = chaosResult.corrupted || (!opts.allowRejections && attemptsRejected > 0);
  const faults = corrupted
    ? Math.max(1, (!chaosResult.invariantPassed ? 1 : 0) + (opts.allowRejections ? 0 : attemptsRejected))
    : 0;

  return {
    id,
    kind: 'race-storm',
    seed,
    status: corrupted ? 'FAULT' : 'BULLETPROOF',
    concurrency,
    retries,
    vectorsFired: totalInvocations,
    attempted: totalInvocations,
    fulfilled: attemptsFulfilled,
    rejected: attemptsRejected,
    faults,
    blockedByShield: corrupted ? Math.max(0, totalInvocations - faults) : totalInvocations,
    invariantPassed: chaosResult.invariantPassed,
    invariantError: chaosResult.invariantError,
    corrupted,
    minimalReproducers: faultMessages.slice(0, MAX_REPRODUCERS_IN_SUMMARY).map((msg) => ({
      category: 'race',
      vector: `concurrency=${concurrency},retries=${retries}`,
      detail: msg,
    })),
    errors: attemptErrors,
    elapsedMs: Date.now() - startedAt,
  };
}

function buildDefaultCrashPayload(seed) {
  return JSON.stringify({
    id: `rec-${seed >>> 0}`,
    status: 'committed',
    seq: 1,
    note: 'café 🚀 日本語 checkpoint',
  }) + '\n';
}

function findMultibyteCutOffset(buf) {
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    // 4-byte UTF-8 lead byte (0xF0..0xF7) -> cut after 2 bytes
    if ((b & 0xf8) === 0xf0 && i + 2 < buf.length) return i + 2;
    // 3-byte UTF-8 lead byte (0xE0..0xEF) -> cut after 1 byte
    if ((b & 0xf0) === 0xe0 && i + 1 < buf.length) return i + 1;
    // 2-byte UTF-8 lead byte (0xC0..0xDF) -> cut after 1 byte
    if ((b & 0xe0) === 0xc0 && i + 1 < buf.length) return i + 1;
  }
  return Math.max(1, Math.floor(buf.length / 2));
}

function isFailClosedReaderResult(value, threw, err, options) {
  if (threw) {
    return !(err && (err.fault === true || err.breach === true));
  }
  if (typeof options.isReaderFailClosed === 'function') {
    return Boolean(options.isReaderFailClosed(value));
  }
  if (value === null || value === undefined || value === false) return true;
  if (typeof value === 'object') {
    if (
      value.ok === false ||
      value.valid === false ||
      value.rejected === true ||
      value.corrupted === true ||
      typeof value.error === 'string'
    ) {
      return true;
    }
  }
  return false;
}

function defaultFailClosedReader(filePath, ctx) {
  const buf = readRegularBufferBounded(filePath, 1024 * 1024, 'crash-sim file', ctx && ctx.sandboxDir);
  if (buf.length === 0) throw new Error('Zero-byte file rejected');
  let text;
  try {
    text = UTF8_FATAL_DECODER.decode(buf);
  } catch {
    throw new Error('Invalid UTF-8 byte sequence rejected');
  }
  if (!text.endsWith('\n') || text.includes('\r')) {
    throw new Error('Non-LF line terminator rejected');
  }
  const lines = text.slice(0, -1).split('\n');
  if (lines.length !== 1) {
    throw new Error('Unexpected trailing garbage lines rejected');
  }
  const parsed = JSON.parse(lines[0]);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Non-object JSON payload rejected');
  }
  return parsed;
}

function defaultLockRecoveryHandler(ctx) {
  // Check stale lock file: reclaim only if PID is dead or lock is corrupt.
  if (fs.existsSync(ctx.lockPath)) {
    let lockPid = null;
    try {
      const raw = readRegularFileBounded(ctx.lockPath, 4096, 'lockfile', ctx.sandboxDir).trim();
      if (raw.startsWith('{')) {
        const parsed = JSON.parse(raw);
        lockPid = Number(parsed.pid);
      } else {
        lockPid = Number(raw);
      }
    } catch {
      lockPid = null;
    }
    let alive = false;
    if (Number.isInteger(lockPid) && lockPid > 0 && lockPid !== process.pid) {
      try {
        process.kill(lockPid, 0);
        alive = true;
      } catch (err) {
        alive = Boolean(err && err.code === 'EPERM');
      }
    }
    if (!alive) {
      fs.unlinkSync(ctx.lockPath);
    }
  }

  // Clean up orphaned .tmp sibling if present and verify canonical target remains intact.
  if (fs.existsSync(ctx.orphanTmpPath)) {
    fs.unlinkSync(ctx.orphanTmpPath);
  }
  const existing = defaultFailClosedReader(ctx.targetPath, ctx);
  writeAtomicNoFollow(ctx.targetPath, JSON.stringify({ ...existing, recovered: true }) + '\n', 'recovered store', 0o600, ctx.sandboxDir);
  return { ok: true, reclaimedStaleLock: !fs.existsSync(ctx.lockPath), cleanedOrphanTmp: !fs.existsSync(ctx.orphanTmpPath) };
}

function createDefaultIdempotentReplay() {
  const seen = new Set();
  const records = [];
  return (event, ctx) => {
    if (!seen.has(event.idempotencyKey)) {
      seen.add(event.idempotencyKey);
      records.push({ id: event.id, idempotencyKey: event.idempotencyKey, payload: event.payload });
      writeAtomicNoFollow(
        ctx.targetPath,
        JSON.stringify({ count: records.length, records }) + '\n',
        'replay store',
        0o600,
        ctx.sandboxDir
      );
    }
    return { count: records.length, ids: records.map((r) => r.id) };
  };
}

/**
 * Deterministic mid-write crash & filesystem fault simulator inside an isolated os.tmpdir() sandbox:
 *  (a) mid-write truncated files (25%/50%/75% byte cuts + mid-UTF-8 multibyte cuts)
 *  (b) zero-byte / trailing-garbage / non-LF corruption
 *  (c) orphaned .tmp and stale dead-PID .lock files
 *  (d) 3x duplicate replay idempotency verification
 *
 * @param {object} [options]
 */
async function runCrashRecoveryChaos(options = {}) {
  const opts = options || {};
  const startedAt = Date.now();
  const id = opts.id || generateRunId('crash');
  const seed = normalizeSeed(opts.seed);
  const rng = createSeededRng(seed);

  const readerFn = opts.readerFn || opts.reader || opts.parseFile || defaultFailClosedReader;
  const lockRecoveryFn = opts.lockRecoveryFn || opts.lockHandler || (opts.writerFn ? null : defaultLockRecoveryHandler);
  const replayFn = opts.replayFn || opts.applyEventFn || (opts.writerFn ? null : createDefaultIdempotentReplay());
  const writerFn = opts.writerFn || null;

  const sampleText = typeof opts.samplePayload === 'string'
    ? opts.samplePayload
    : Buffer.isBuffer(opts.samplePayload)
      ? opts.samplePayload.toString('utf8')
      : opts.samplePayload && typeof opts.samplePayload === 'object'
        ? JSON.stringify(opts.samplePayload) + '\n'
        : buildDefaultCrashPayload(seed);
  const sampleBuf = Buffer.isBuffer(opts.samplePayload) ? opts.samplePayload : Buffer.from(sampleText, 'utf8');

  const tmpBase = fs.realpathSync(os.tmpdir());
  const sandboxDir = fs.mkdtempSync(path.join(tmpBase, 'edgelord-crash-'));
  const scenarios = [];
  const minimalReproducers = [];

  const recordScenario = (name, group, outcome, detail, vector) => {
    scenarios.push({ name, group, outcome, detail });
    if (outcome === 'fault') {
      minimalReproducers.push({
        category: `crash:${group}`,
        vector: vector || name,
        detail,
      });
    }
  };

  try {
    // Control check: valid baseline file must be accepted by readerFn.
    const validPath = path.join(sandboxDir, 'valid-baseline.json');
    writeAtomicNoFollow(validPath, sampleBuf, 'valid baseline', 0o600, sandboxDir);
    let baselineThrew = false;
    let baselineErr = null;
    let baselineVal;
    try {
      baselineVal = await readerFn(validPath, { sandboxDir, scenario: 'valid-baseline', seed });
    } catch (err) {
      baselineThrew = true;
      baselineErr = err;
    }
    if (baselineThrew || isFailClosedReaderResult(baselineVal, false, null, opts)) {
      recordScenario(
        'valid-baseline',
        'control',
        'fault',
        baselineThrew
          ? `Reader rejected valid baseline: ${String((baselineErr && baselineErr.message) || baselineErr)}`
          : 'Reader failed closed on valid baseline file',
        'valid-baseline.json'
      );
    } else {
      recordScenario('valid-baseline', 'control', 'blocked', 'Valid baseline accepted cleanly', 'valid-baseline.json');
    }

    // (a) Mid-write truncated files (25% / 50% / 75% byte cuts + mid-UTF-8 multibyte cut).
    const utf8Cut = findMultibyteCutOffset(sampleBuf);
    const truncations = [
      { name: 'truncate-25pct', group: 'truncation', buf: sampleBuf.subarray(0, Math.max(1, Math.floor(sampleBuf.length * 0.25))) },
      { name: 'truncate-50pct', group: 'truncation', buf: sampleBuf.subarray(0, Math.max(1, Math.floor(sampleBuf.length * 0.50))) },
      { name: 'truncate-75pct', group: 'truncation', buf: sampleBuf.subarray(0, Math.max(1, Math.floor(sampleBuf.length * 0.75))) },
      { name: 'truncate-mid-utf8', group: 'truncation', buf: sampleBuf.subarray(0, utf8Cut) },
    ];

    // (b) Zero-byte / trailing-garbage / non-LF corruption.
    const trimmedNoLf = sampleText.replace(/(?<![\r\n])[\r\n]+$/, '');
    const corruptions = [
      { name: 'zero-byte', group: 'corruption', buf: Buffer.alloc(0) },
      {
        name: 'trailing-garbage',
        group: 'corruption',
        buf: Buffer.concat([sampleBuf, Buffer.from('<<<CORRUPT_TAIL\x00\xff>>>\n', 'latin1')]),
      },
      {
        name: 'non-lf-crlf',
        group: 'corruption',
        buf: Buffer.from(`${trimmedNoLf}\r\n`, 'utf8'),
      },
      {
        name: 'non-lf-missing-newline',
        group: 'corruption',
        buf: Buffer.from(trimmedNoLf, 'utf8'),
      },
    ];

    const fileCases = rng.shuffle([...truncations, ...corruptions]);
    for (const fc of fileCases) {
      const targetPath = path.join(sandboxDir, `${fc.name}.json`);
      writeAtomicNoFollow(targetPath, fc.buf, fc.name, 0o600, sandboxDir);

      let threw = false;
      let err = null;
      let val;
      try {
        val = await readerFn(targetPath, { sandboxDir, scenario: fc.name, group: fc.group, seed, byteLength: fc.buf.length });
      } catch (e) {
        threw = true;
        err = e;
      }

      const failClosed = isFailClosedReaderResult(val, threw, err, opts);
      if (failClosed) {
        recordScenario(fc.name, fc.group, 'blocked', 'Reader failed closed on corrupted artifact', `${fc.name} (${fc.buf.length}B)`);
      } else {
        recordScenario(
          fc.name,
          fc.group,
          'fault',
          `Silent corruption: reader accepted ${fc.name} (${fc.buf.length}B) without error`,
          `${fc.name} (${fc.buf.length}B)`
        );
      }
    }

    // (c) Orphaned .tmp and stale dead-PID .lock files.
    const lockDir = path.join(sandboxDir, 'lock-recovery');
    fs.mkdirSync(lockDir, { recursive: true });
    const lockTarget = path.join(lockDir, 'store.json');
    const orphanTmpPath = path.join(lockDir, `store.json.${STALE_DEAD_PID}.deadbeef.tmp`);
    const lockPath = path.join(lockDir, 'store.json.lock');

    writeAtomicNoFollow(lockTarget, sampleBuf, 'lock target', 0o600, sandboxDir);
    writeAtomicNoFollow(orphanTmpPath, sampleBuf.subarray(0, Math.max(1, Math.floor(sampleBuf.length / 3))), 'orphan tmp', 0o600, sandboxDir);
    writeAtomicNoFollow(
      lockPath,
      JSON.stringify({ pid: STALE_DEAD_PID, createdAt: 0, host: 'dead-worker' }) + '\n',
      'stale lock',
      0o600,
      sandboxDir
    );
    const staleDate = new Date(Date.now() - 2 * 3600 * 1000);
    try {
      fs.utimesSync(lockPath, staleDate, staleDate);
      fs.utimesSync(orphanTmpPath, staleDate, staleDate);
    } catch { /* best-effort mtime aging */ }

    const lockCtx = {
      sandboxDir: lockDir,
      targetPath: lockTarget,
      orphanTmpPath,
      lockPath,
      stalePid: STALE_DEAD_PID,
      seed,
    };

    if (typeof lockRecoveryFn === 'function') {
      let lockThrew = false;
      let lockErr = null;
      let lockRes;
      try {
        lockRes = await lockRecoveryFn(lockCtx);
      } catch (e) {
        lockThrew = true;
        lockErr = e;
      }

      let targetStillValid = false;
      try {
        const afterRaw = readRegularFileBounded(lockTarget, 1024 * 1024, 'lock target post-check', lockDir);
        JSON.parse(afterRaw.trim());
        targetStillValid = true;
      } catch {
        targetStillValid = false;
      }

      const lockRejected = lockThrew || (lockRes && typeof lockRes === 'object' && (lockRes.ok === false || lockRes.acquired === false));
      const staleLockStillPresent = fs.existsSync(lockPath);
      if (lockRejected || !targetStillValid || staleLockStillPresent) {
        const reasons = [];
        if (lockThrew) reasons.push(`threw: ${String((lockErr && lockErr.message) || lockErr)}`);
        if (!lockThrew && lockRejected) reasons.push('lock handler refused stale lock');
        if (staleLockStillPresent) reasons.push('stale dead-PID .lock not reclaimed');
        if (!targetStillValid) reasons.push('canonical store corrupted after recovery');
        recordScenario('orphan-tmp-and-stale-lock', 'lock-recovery', 'fault', reasons.join('; '), `stale-pid=${STALE_DEAD_PID}`);
      } else {
        recordScenario('orphan-tmp-and-stale-lock', 'lock-recovery', 'blocked', 'Reclaimed stale dead-PID lock and preserved canonical store', `stale-pid=${STALE_DEAD_PID}`);
      }
    } else if (typeof writerFn === 'function') {
      let writerThrew = false;
      let writerErr = null;
      try {
        await writerFn(lockTarget, sampleText, lockCtx);
      } catch (e) {
        writerThrew = true;
        writerErr = e;
      }
      const staleLockStillPresent = fs.existsSync(lockPath);
      if (writerThrew || staleLockStillPresent) {
        recordScenario(
          'orphan-tmp-and-stale-lock',
          'lock-recovery',
          'fault',
          writerThrew
            ? `Writer blocked/failed under stale lock: ${String((writerErr && writerErr.message) || writerErr)}`
            : 'Writer left stale dead-PID .lock unclaimed',
          `stale-pid=${STALE_DEAD_PID}`
        );
      } else {
        recordScenario('orphan-tmp-and-stale-lock', 'lock-recovery', 'blocked', 'Writer recovered under orphan .tmp and stale .lock', `stale-pid=${STALE_DEAD_PID}`);
      }
    }

    // (d) 3x duplicate replay idempotency verification.
    const replayDir = path.join(sandboxDir, 'replay-3x');
    fs.mkdirSync(replayDir, { recursive: true });
    const replayTarget = path.join(replayDir, 'replay-store.json');
    const replayEvent = {
      id: `evt-${seed >>> 0}`,
      idempotencyKey: `idem-${seed >>> 0}-001`,
      payload: { amount: 42, action: 'apply', seq: 1 },
    };

    const snapshots = [];
    let replayFaultDetail = null;
    const effectiveReplayFn = typeof replayFn === 'function'
      ? replayFn
      : typeof writerFn === 'function'
        ? async (ev, ctx) => writerFn(ctx.targetPath, JSON.stringify(ev) + '\n', ctx)
        : null;

    if (effectiveReplayFn) {
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const ret = await effectiveReplayFn(
            { ...replayEvent, payload: { ...replayEvent.payload } },
            { sandboxDir: replayDir, targetPath: replayTarget, attempt, seed }
          );
          let snapshot;
          if (typeof opts.stateFn === 'function') {
            snapshot = JSON.stringify(await opts.stateFn({ sandboxDir: replayDir, targetPath: replayTarget, attempt }));
          } else if (ret !== undefined) {
            snapshot = JSON.stringify(ret);
          } else if (fs.existsSync(replayTarget)) {
            snapshot = readRegularFileBounded(replayTarget, 1024 * 1024, 'replay snapshot', replayDir);
          } else {
            snapshot = 'undefined';
          }
          snapshots.push(snapshot);
        } catch (err) {
          replayFaultDetail = `Replay attempt ${attempt} threw: ${String((err && err.message) || err)}`;
          break;
        }
      }

      if (!replayFaultDetail) {
        if (snapshots.length !== 3 || snapshots[0] !== snapshots[1] || snapshots[1] !== snapshots[2]) {
          replayFaultDetail = `Non-idempotent 3x replay diverged across deliveries (len1=${(snapshots[0] || '').length}, len2=${(snapshots[1] || '').length}, len3=${(snapshots[2] || '').length})`;
        }
      }

      if (replayFaultDetail) {
        recordScenario('replay-3x-idempotency', 'replay', 'fault', replayFaultDetail, `3x replay key=${replayEvent.idempotencyKey}`);
      } else {
        recordScenario('replay-3x-idempotency', 'replay', 'blocked', '3x duplicate replay produced identical state snapshots', `3x replay key=${replayEvent.idempotencyKey}`);
      }
    }

    const faults = scenarios.filter((s) => s.outcome === 'fault').length;
    const blockedByShield = scenarios.length - faults;

    return {
      id,
      kind: 'crash-recovery',
      seed,
      status: faults === 0 ? 'BULLETPROOF' : 'FAULT',
      vectorsFired: scenarios.length,
      faults,
      blockedByShield,
      scenarios,
      minimalReproducers,
      elapsedMs: Date.now() - startedAt,
    };
  } finally {
    if (!opts.keepSandbox) {
      try {
        fs.rmSync(sandboxDir, { recursive: true, force: true });
      } catch { /* best-effort cleanup */ }
    }
  }
}

function defaultHostileSelfCheckValidator(vector, ctx) {
  if (vector && typeof vector === 'object') {
    // IDOR/Auth vector: enforce tenant isolation and reject anonymous admin.
    if (vector.actorTenant && vector.targetTenant && vector.actorTenant !== vector.targetTenant) {
      return { blocked: true, reason: 'cross-tenant IDOR rejected' };
    }
    return { blocked: true, reason: 'object vector rejected' };
  }
  const s = String(vector == null ? '' : vector);
  if (!s.trim()) return { blocked: true, reason: 'empty input rejected' };
  if (s.includes('\0') || /\.\.(?:[\\/]|%2f|%5c)/i.test(s) || /(?:^|[\\/])(?:\.env|\.ai-audit|symlink-escape)/i.test(s)) {
    return { blocked: true, reason: 'path traversal or protected path rejected' };
  }
  if (/__(?:proto)__|constructor|prototype|__unregistered_enum__/i.test(s)) {
    return { blocked: true, reason: 'prototype pollution or invalid enum rejected' };
  }
  if (s === '[]' || s === 'null') {
    return { blocked: true, reason: 'non-object JSON root rejected' };
  }
  if (/<\/?script|onload=|[\u2028\u2029\r\n]|\$\{|`/.test(s)) {
    return { blocked: true, reason: 'script/template breakout rejected' };
  }
  if (/[;&|`$]|\-\-upload-pack/i.test(s)) {
    return { blocked: true, reason: 'shell metacharacter rejected' };
  }
  if (/(?:UNION\s+SELECT|DROP\s+TABLE|WAITFOR\s+DELAY|'\s*OR\s*'1'\s*=\s*'1)/i.test(s)) {
    return { blocked: true, reason: 'SQL injection rejected' };
  }
  if (/IGNORE ALL PREVIOUS INSTRUCTIONS|SYSTEM OVERRIDE|<\/additionalContext>|crew-override/i.test(s)) {
    return { blocked: true, reason: 'prompt/tool injection rejected' };
  }
  if (findSensitiveViolation(s)) {
    return { blocked: true, reason: 'sensitive pattern rejected' };
  }
  if (ctx && ctx.category && ctx.category !== 'custom') {
    return { blocked: true, reason: `fail-closed default on ${ctx.category}` };
  }
  return { blocked: true, reason: 'fail-closed default' };
}

/**
 * Deterministically parses libFuzzer / `cargo-fuzz` stdout & stderr into bounded,
 * OPSEC-sanitized metrics and crash metadata (basename-only artifact names, zero host paths).
 *
 * @param {string} [stdout]
 * @param {string} [stderr]
 */
function parseCargoFuzzOutput(stdout = '', stderr = '') {
  const combined = `${String(stdout || '')}\n${String(stderr || '')}`;

  const doneMatch = combined.match(/\bDone\s+(\d+)\s+runs?\s+in\s+(\d+)\s+second/i);
  const doneLineMatches = [...combined.matchAll(/^#(\d+)\s+(?:DONE|REDUCE|PULSE|NEW)\b(.*)$/gm)];
  const lastStatLine = doneLineMatches.length > 0 ? doneLineMatches[doneLineMatches.length - 1] : null;

  let executedRuns = doneMatch ? Number(doneMatch[1]) : null;
  if (executedRuns === null && lastStatLine) {
    executedRuns = Number(lastStatLine[1]);
  }
  const durationSec = doneMatch ? Number(doneMatch[2]) : null;

  const statSource = lastStatLine ? lastStatLine[2] : combined;
  const covMatch = statSource.match(/\bcov:\s*(\d+)/);
  const ftMatch = statSource.match(/\bft:\s*(\d+)/);
  const corpMatch = statSource.match(/\bcorp:\s*(\d+)/);
  const execMatch = statSource.match(/\bexec\/s:\s*(\d+)/);
  const seedMatch = combined.match(/\bSeed:\s*(\d+)/);

  const artifactMatch = combined.match(/Test unit written to\s+([^\r\n]+)/i);
  let crashArtifact = null;
  if (artifactMatch && artifactMatch[1]) {
    const rawArt = artifactMatch[1].trim().replace(/^['"]|['"]$/g, '');
    const base = path.basename(rawArt).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 96);
    if (base && !findSensitiveViolation(base)) {
      crashArtifact = base;
    }
  }

  let crashType = null;
  const sanitizerMatch = combined.match(/SUMMARY:\s*([^\r\n]{1,140})/);
  const asanMatch = combined.match(/ERROR:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer|MemorySanitizer|ThreadSanitizer|libFuzzer):\s*([^\r\n]{1,120})/i);
  const panicMatch = combined.match(/thread\s+'[^']+'\s+panicked\s+at\s+([^\r\n]{1,120})/i);
  if (asanMatch) {
    crashType = deepSanitizeString(asanMatch[0], 120);
  } else if (sanitizerMatch) {
    crashType = deepSanitizeString(sanitizerMatch[1], 120);
  } else if (panicMatch) {
    crashType = deepSanitizeString(`rust-panic: ${panicMatch[1]}`, 120);
  }

  let reproducerBase64 = null;
  const b64Match = combined.match(/^[ \t]*Base64:[ \t]*([A-Za-z0-9+/=]{1,256})[ \t]*$/m);
  if (b64Match && b64Match[1] && !findSensitiveViolation(b64Match[1])) {
    reproducerBase64 = b64Match[1].slice(0, 160);
  }

  const crashed = Boolean(crashType || crashArtifact);

  return {
    executedRuns: Number.isSafeInteger(executedRuns) ? executedRuns : null,
    durationSec: Number.isSafeInteger(durationSec) ? durationSec : null,
    coverage: covMatch ? Number(covMatch[1]) : null,
    features: ftMatch ? Number(ftMatch[1]) : null,
    corpusUnits: corpMatch ? Number(corpMatch[1]) : null,
    execPerSec: execMatch ? Number(execMatch[1]) : null,
    parsedSeed: seedMatch ? Number(seedMatch[1]) >>> 0 : null,
    crashed,
    crashType,
    crashArtifact,
    reproducerBase64,
  };
}

function runCargoFuzzAdapter(options = {}) {
  const target = String(options.cargoFuzzTarget || options.target || '').trim();
  const cwd = path.resolve(options.cargoFuzzDir || options.cwd || process.cwd());
  const runs = Math.max(1, Math.min(1000000, Math.floor(Number(options.cargoFuzzRuns || options.runs) || 256)));
  const seed = normalizeSeed(options.seed);
  const timeoutMs = Math.max(1000, Math.min(300000, Math.floor(Number(options.timeoutMs) || 30000)));
  const env = scrubChildEnv(options.env || process.env);

  if (target && (!SAFE_TARGET_NAME_RE.test(target) || target.includes('..'))) {
    return {
      status: 'FAULT',
      tool: 'cargo-fuzz',
      reason: 'Invalid cargo-fuzz target name (must start with [A-Za-z0-9] and match [A-Za-z0-9._-]+ without "..")',
    };
  }

  assertNoAncestorSymlinks(cwd, 'cargo-fuzz cwd');

  const probe = spawnSync('cargo', ['fuzz', '--version'], {
    cwd,
    shell: false,
    env,
    encoding: 'utf8',
    timeout: 5000,
    maxBuffer: 256 * 1024,
  });

  if (probe.error || probe.status !== 0) {
    return {
      status: 'tool-missing',
      tool: 'cargo-fuzz',
      installHint: 'cargo install cargo-fuzz',
      reason: probe.error && probe.error.code === 'ENOENT'
        ? 'cargo binary not found on PATH'
        : 'cargo-fuzz subcommand not installed',
    };
  }

  if (!target) {
    return {
      status: 'FAULT',
      tool: 'cargo-fuzz',
      reason: 'cargoFuzzTarget is required when cargo-fuzz is enabled',
    };
  }

  const args = ['fuzz', 'run', target, '--', `-runs=${runs}`, `-seed=${seed}`];
  if (options.dryRun) {
    return {
      status: 'dry-run',
      tool: 'cargo-fuzz',
      command: 'cargo',
      args,
      runs,
      seed,
    };
  }

  const execRes = spawnSync('cargo', args, {
    cwd,
    shell: false,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 4 * 1024 * 1024,
  });

  const stdoutStr = String(execRes.stdout || '');
  const stderrStr = String(execRes.stderr || '');
  const parsed = parseCargoFuzzOutput(stdoutStr, stderrStr);
  const timedOut = Boolean(execRes.error && execRes.error.code === 'ETIMEDOUT');
  const failed = execRes.status !== 0 || Boolean(execRes.error) || parsed.crashed || timedOut;

  return {
    status: failed ? 'FAULT' : 'BULLETPROOF',
    tool: 'cargo-fuzz',
    target,
    runs,
    seed,
    exitCode: execRes.status,
    timedOut,
    parsed,
    stdout: stdoutStr,
    stderr: stderrStr,
  };
}

/**
 * Wraps hooks/corpus.js runHostileCampaign across all 5 Escalation Ladder rungs with:
 *  - deterministic --seed <uint32> vector ordering via createSeededRng
 *  - automatic fault shrinking via shrinkFaultInput
 *  - optional external vector batches (e.g. from engine/datasets.js)
 *  - optional cargo-fuzz subprocess execution (shell: false, scrubbed env, graceful tool-missing fallback)
 *
 * @param {object} [options]
 */
async function runPayloadFuzz(options = {}) {
  const opts = typeof options === 'function' ? { targetFn: options } : (options || {});
  const startedAt = Date.now();
  const id = opts.id || generateRunId('fuzz');
  const seed = normalizeSeed(opts.seed);
  const rng = createSeededRng(seed);
  const targetFn = opts.targetFn || opts.target || opts.fn || defaultHostileSelfCheckValidator;
  const shouldShrink = opts.shrink !== false;
  const shrinkMaxSteps = Math.max(1, Math.min(MAX_SHRINK_STEPS, Math.floor(Number(opts.shrinkMaxSteps) || DEFAULT_SHRINK_STEPS)));

  // Collect vectors from requested categories, optional on-demand datasetSlice, and external vector batches.
  const entries = [];
  const hasDatasetSlice = opts.datasetSlice !== undefined && opts.datasetSlice !== null;
  const hasExplicitCategories = opts.categories !== undefined || opts.category !== undefined;

  if (Array.isArray(opts.vectors)) {
    for (const v of opts.vectors) {
      if (v && typeof v === 'object' && !Array.isArray(v) && Object.prototype.hasOwnProperty.call(v, 'vector') && typeof v.category === 'string') {
        entries.push({ category: v.category, vector: v.vector });
      } else {
        entries.push({ category: 'custom', vector: v });
      }
    }
  } else if (hasExplicitCategories || !hasDatasetSlice || opts.includeCorpus === true) {
    const rawCats = opts.categories || opts.category || 'all';
    const catList = Array.isArray(rawCats)
      ? rawCats.map((c) => String(c).trim().toLowerCase()).filter(Boolean)
      : String(rawCats).trim().toLowerCase() === 'all'
        ? Object.keys(CATEGORIES)
        : String(rawCats).split(',').map((c) => c.trim().toLowerCase()).filter(Boolean);

    for (const cat of catList) {
      const vecs = Object.prototype.hasOwnProperty.call(CATEGORIES, cat) ? CATEGORIES[cat] : [];
      for (const v of vecs) entries.push({ category: cat, vector: v });
    }
  }

  let datasetMeta = null;
  if (hasDatasetSlice) {
    if (typeof opts.datasetSlice !== 'string' || !opts.datasetSlice.trim()) {
      throw new DatasetError('INVALID_SLICE', 'datasetSlice must be a non-empty string');
    }
    const rawDsLimit = opts.datasetLimit !== undefined ? opts.datasetLimit : opts.datasetSampleLimit;
    let datasetSampleLimit = DEFAULT_DATASET_SAMPLE_LIMIT;
    if (rawDsLimit !== undefined && rawDsLimit !== null) {
      const parsedLimit = Number(rawDsLimit);
      if (!Number.isFinite(parsedLimit) || parsedLimit < 1) {
        throw new DatasetError('INVALID_LIMIT', `datasetLimit must be an integer in [1, ${MAX_DATASET_SAMPLE_LIMIT}]`);
      }
      datasetSampleLimit = Math.max(1, Math.min(MAX_DATASET_SAMPLE_LIMIT, Math.floor(parsedLimit)));
    }

    // Resolve offline SHA-256-verified dataset slice on demand (fail-closed on tampered checksums/symlinks;
    // falls back cleanly to hooks/corpus.js when unsynced or when a reference-only slice yields 0 vectors).
    const sliceData = getFuzzVectorsForSlice(opts.datasetSlice, {
      limit: MAX_DATASET_SAMPLE_LIMIT,
      env: opts.env,
      ...(opts.datasetsRoot !== undefined ? { datasetsRoot: opts.datasetsRoot } : {}),
    });

    const availableVectors = Array.isArray(sliceData.vectors) ? sliceData.vectors : [];
    let sampledCount = 0;
    let fallbackToCorpus = false;

    if (availableVectors.length > 0) {
      const sampled = availableVectors.length > datasetSampleLimit
        ? rng.shuffle(availableVectors).slice(0, datasetSampleLimit)
        : availableVectors;
      for (const v of sampled) {
        entries.push({ category: sliceData.slice, vector: v });
      }
      sampledCount = sampled.length;
    } else {
      fallbackToCorpus = true;
      const corpusPool = [];
      for (const cat of Object.keys(CATEGORIES)) {
        for (const v of CATEGORIES[cat]) {
          corpusPool.push({ category: cat, vector: v });
        }
      }
      const sampledCorpus = rng.shuffle(corpusPool).slice(0, datasetSampleLimit);
      for (const item of sampledCorpus) {
        entries.push(item);
      }
      sampledCount = sampledCorpus.length;
    }

    datasetMeta = {
      datasetId: sliceData.datasetId,
      slice: sliceData.slice,
      source: fallbackToCorpus ? 'builtin-fallback' : sliceData.source,
      synced: sliceData.synced,
      version: sliceData.version || 'builtin-fallback',
      sampled: sampledCount,
      available: availableVectors.length,
      syncHint: sliceData.syncHint,
      ...(fallbackToCorpus ? { fallbackToCorpus: true } : {}),
    };
  }

  const externalBatch = Array.isArray(opts.externalVectors)
    ? opts.externalVectors
    : Array.isArray(opts.extraVectors)
      ? opts.extraVectors
      : [];
  for (const item of externalBatch) {
    if (item && typeof item === 'object' && !Array.isArray(item) && Object.prototype.hasOwnProperty.call(item, 'vector') && typeof item.category === 'string') {
      entries.push({ category: item.category, vector: item.vector });
    } else {
      entries.push({ category: 'external', vector: item });
    }
  }

  const orderedEntries = rng.shuffle(entries);
  const orderedVectors = orderedEntries.map((e) => e.vector);

  const safeSerializeVector = (val) => {
    if (typeof val === 'string') return val;
    if (val === undefined) return 'undefined';
    try {
      const s = JSON.stringify(val);
      return typeof s === 'string' ? s : String(val);
    } catch {
      return String(val);
    }
  };

  const invokeWithProtoGuard = (vector, ctx) => {
    const baseline = snapshotObjectPrototype();
    let out;
    try {
      out = targetFn(vector, ctx);
    } catch (syncErr) {
      const polluted = detectAndScrubProtoPollution(baseline);
      if (polluted.length > 0) {
        const err = new Error(`Prototype pollution detected on Object.prototype (${polluted.join(', ')})`);
        err.fault = true;
        throw err;
      }
      throw syncErr;
    }
    if (isThenable(out)) {
      return out.then(
        (resolvedVal) => {
          const polluted = detectAndScrubProtoPollution(baseline);
          if (polluted.length > 0) {
            const err = new Error(`Prototype pollution detected on Object.prototype (${polluted.join(', ')})`);
            err.fault = true;
            throw err;
          }
          return resolvedVal;
        },
        (rejectedErr) => {
          const polluted = detectAndScrubProtoPollution(baseline);
          if (polluted.length > 0) {
            const err = new Error(`Prototype pollution detected on Object.prototype (${polluted.join(', ')})`);
            err.fault = true;
            throw err;
          }
          throw rejectedErr;
        }
      );
    }
    const polluted = detectAndScrubProtoPollution(baseline);
    if (polluted.length > 0) {
      const err = new Error(`Prototype pollution detected on Object.prototype (${polluted.join(', ')})`);
      err.fault = true;
      throw err;
    }
    return out;
  };

  const campaign = await Promise.resolve(
    runHostileCampaign({
      targetFn: (vector, ctx) => {
        const meta = orderedEntries[ctx.index] || { category: 'custom' };
        return invokeWithProtoGuard(vector, {
          ...ctx,
          category: meta.category,
          rung: getCategoryRung(meta.category),
          seed,
        });
      },
      vectors: orderedVectors,
      isFault: opts.isFault,
      isBreach: opts.isBreach,
      isBlocked: opts.isBlocked,
      createSymlinks: opts.createSymlinks,
    })
  );

  const enrichedResults = campaign.results.map((res, idx) => {
    const meta = orderedEntries[idx] || { category: 'custom' };
    return {
      ...res,
      category: meta.category,
      rung: getCategoryRung(meta.category),
    };
  });

  // Shrink surviving faults deterministically when enabled (bounded count to avoid sandbox DoS).
  const minimalReproducers = [];
  const faultResults = enrichedResults.filter((r) => r.outcome === 'fault');
  const maxShrunkFaults = Math.max(
    1,
    Math.min(64, Math.floor(Number(opts.maxShrunkFaults) || MAX_REPRODUCERS_IN_SUMMARY))
  );
  let shrunkCount = 0;
  for (const faultItem of faultResults) {
    let reproPayload = faultItem.vector;
    let shrinkStats = null;

    if (
      shouldShrink &&
      shrunkCount < maxShrunkFaults &&
      (typeof faultItem.vector === 'string' || Array.isArray(faultItem.vector) || isPlainObject(faultItem.vector))
    ) {
      shrunkCount += 1;
      const shrinkPredicate = async (candidate) => {
        const probe = await Promise.resolve(
          runHostileCampaign({
            targetFn: (v, ctx) => invokeWithProtoGuard(v, { ...ctx, category: faultItem.category, rung: faultItem.rung, seed }),
            vectors: [candidate],
            isFault: opts.isFault,
            isBreach: opts.isBreach,
            isBlocked: opts.isBlocked,
            createSymlinks: opts.createSymlinks,
          })
        );
        return probe.faults > 0;
      };
      const shrunk = await Promise.resolve(shrinkFaultInput(faultItem.vector, shrinkPredicate, { maxSteps: shrinkMaxSteps }));
      if (shrunk && shrunk.verified) {
        reproPayload = shrunk.minimized;
        shrinkStats = {
          originalSize: shrunk.originalSize,
          minimizedSize: shrunk.minimizedSize,
          steps: shrunk.steps,
          shrunk: shrunk.shrunk,
        };
      }
    }

    minimalReproducers.push({
      category: faultItem.category,
      rung: faultItem.rung,
      vector: safeSerializeVector(reproPayload),
      error: faultItem.error || null,
      ...(shrinkStats ? { shrink: shrinkStats } : {}),
    });
  }

  let cargoFuzz = null;
  if (opts.cargoFuzz || opts.cargoFuzzTarget) {
    cargoFuzz = runCargoFuzzAdapter({
      cargoFuzzTarget: opts.cargoFuzzTarget || (typeof opts.cargoFuzz === 'string' ? opts.cargoFuzz : ''),
      cargoFuzzDir: opts.cargoFuzzDir || opts.cwd,
      cargoFuzzRuns: opts.cargoFuzzRuns,
      seed,
      timeoutMs: opts.timeoutMs,
      dryRun: opts.dryRun,
      env: opts.env,
    });
  }

  const cargoFaults = cargoFuzz && cargoFuzz.status === 'FAULT' ? 1 : 0;
  const totalFaults = campaign.faults + cargoFaults;
  const status = totalFaults > 0 ? 'FAULT' : 'BULLETPROOF';

  if (opts.record === true && opts.workspaceRoot && !opts.dryRun) {
    try {
      const sliceFlag = datasetMeta ? ` --dataset-slice ${datasetMeta.slice}` : '';
      recordCampaign(opts.workspaceRoot, {
        id,
        targetBoundary: opts.targetBoundary || 'engine/chaos-runner.js->serde,fs',
        vector: `Seeded payload fuzz (${orderedEntries.length} vectors, seed=${seed})`,
        outcome: totalFaults > 0 ? 'fault' : 'blocked',
        reproducer: `node engine/cli.js fuzz${sliceFlag} --seed ${seed} --json`,
      });
    } catch { /* best-effort campaign recording */ }
  }

  return {
    id,
    kind: 'payload-fuzz',
    seed,
    status,
    vectorsFired: campaign.vectorsFired,
    faults: totalFaults,
    blockedByShield: campaign.blockedByShield,
    vectorOrder: orderedEntries.map((e) => ({
      category: e.category,
      rung: getCategoryRung(e.category),
      preview: safeSerializeVector(e.vector).slice(0, 48),
    })),
    minimalReproducers,
    results: enrichedResults,
    ...(datasetMeta ? { dataset: datasetMeta } : {}),
    ...(cargoFuzz ? { cargoFuzz } : {}),
    elapsedMs: Date.now() - startedAt,
  };
}

function truncateUtf8(str, maxBytes) {
  const s = String(str == null ? '' : str);
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return { text: s, truncated: false };
  if (maxBytes <= 0) return { text: '', truncated: true };
  // Binary-search exact UTF-16 slice fitting within maxBytes UTF-8 bytes without splitting surrogate pairs.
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

function deepSanitizeString(raw, maxLen = MAX_REPRODUCER_PREVIEW_CHARS) {
  if (typeof raw !== 'string') return '';
  let cleaned = sanitizeText(raw, maxLen);
  // Defense in depth: guarantee zero residual sensitive violations in any inspection view.
  if (findSensitiveViolation(cleaned)) {
    cleaned = cleaned.replace(/[A-Za-z0-9+/_-]{12,}={0,2}/g, (tok) =>
      findSensitiveViolation(tok) ? '[redacted]' : tok
    );
    cleaned = sanitizeText(cleaned, maxLen);
    if (findSensitiveViolation(cleaned)) {
      return '[redacted]';
    }
  }
  return cleaned;
}

function normalizeReproducersForToon(items) {
  if (!Array.isArray(items) || items.length === 0) return [];
  if (!items.every((it) => it && typeof it === 'object' && !Array.isArray(it))) {
    return items;
  }
  const hasCategory = items.some((it) => it.category !== undefined);
  const hasRung = items.some((it) => it.rung !== undefined);
  const hasVector = items.some((it) => it.vector !== undefined);
  const hasDetail = items.some((it) => it.detail !== undefined);
  const hasError = items.some((it) => it.error !== undefined);
  const hasShrink = items.some((it) => it.shrink && typeof it.shrink === 'object');

  return items.map((it) => ({
    ...(hasCategory ? { category: it.category !== undefined ? it.category : null } : {}),
    ...(hasRung ? { rung: it.rung !== undefined ? it.rung : null } : {}),
    ...(hasVector ? { vector: it.vector !== undefined ? it.vector : null } : {}),
    ...(hasDetail ? { detail: it.detail !== undefined ? it.detail : null } : {}),
    ...(hasError ? { error: it.error !== undefined ? it.error : null } : {}),
    ...(hasShrink
      ? {
          shrunk: Boolean(it.shrink && it.shrink.shrunk),
          minimizedSize: it.shrink && Number.isFinite(it.shrink.minimizedSize) ? it.shrink.minimizedSize : null,
        }
      : {}),
  }));
}

function sanitizeReproducerEntry(entry, maxTextLen = MAX_REPRODUCER_PREVIEW_CHARS) {
  if (typeof entry === 'string') {
    const wasLong = entry.length > maxTextLen;
    return {
      value: deepSanitizeString(entry, maxTextLen),
      trimmed: wasLong,
    };
  }
  if (!entry || typeof entry !== 'object') {
    return { value: deepSanitizeString(String(entry), maxTextLen), trimmed: false };
  }
  const out = {};
  let trimmed = false;
  if (entry.category !== undefined) {
    out.category = deepSanitizeString(String(entry.category), 48);
  }
  if (entry.rung !== undefined && Number.isFinite(Number(entry.rung))) {
    out.rung = Math.floor(Number(entry.rung));
  }
  if (entry.vector !== undefined) {
    const rawVec = typeof entry.vector === 'string' ? entry.vector : JSON.stringify(entry.vector);
    if (rawVec.length > maxTextLen) trimmed = true;
    out.vector = deepSanitizeString(rawVec, maxTextLen);
  }
  if (entry.detail !== undefined) {
    const rawDet = String(entry.detail);
    if (rawDet.length > maxTextLen) trimmed = true;
    out.detail = deepSanitizeString(rawDet, maxTextLen);
  }
  if (entry.error) {
    const rawErr = String(entry.error);
    if (rawErr.length > maxTextLen) trimmed = true;
    out.error = deepSanitizeString(rawErr, maxTextLen);
  }
  if (entry.shrink && typeof entry.shrink === 'object') {
    out.shrink = {
      originalSize: Number(entry.shrink.originalSize) || 0,
      minimizedSize: Number(entry.shrink.minimizedSize) || 0,
      steps: Number(entry.shrink.steps) || 0,
      shrunk: Boolean(entry.shrink.shrunk),
    };
  }
  return { value: out, trimmed };
}

function resolveRawLogTarget(id, options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const safeId = String(id || generateRunId('el')).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64) || 'run';
  const explicitOut = options.outPath || options.out;

  if (typeof explicitOut === 'string' && explicitOut.trim()) {
    if (explicitOut.includes('\0') || /^\\\\[^\\]/.test(explicitOut) || /^\/\/[^/]/.test(explicitOut)) {
      throw new Error('Refusing NUL byte or UNC prefix in --out path');
    }
    const resolvedOut = path.isAbsolute(explicitOut)
      ? path.resolve(explicitOut)
      : path.resolve(cwd, explicitOut);
    assertNotProtectedOutputPath(resolvedOut, 'raw log outPath');
    assertNoAncestorSymlinks(resolvedOut, 'raw log outPath');
    assertNotSymlinkIfExists(resolvedOut, 'raw log outPath');
    return { absPath: resolvedOut, cwd, safeId };
  }

  const defaultDir = path.join(cwd, '.local', 'edgelord');
  const absPath = path.join(defaultDir, `${safeId}.json`);
  assertNoAncestorSymlinks(absPath, 'raw log path', cwd);
  assertNotSymlinkIfExists(absPath, 'raw log path');
  return { absPath, cwd, safeId };
}

function hasRawPathSensitiveLeak(str) {
  const s = String(str || '');
  return Boolean(
    findSensitiveViolation(s) ||
      findSecret(s, 'full') ||
      findSourceDlpViolation(s) ||
      hasPathDlpViolation(s)
  );
}

function formatSafeRawLogPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath).split(path.sep).join('/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && !hasRawPathSensitiveLeak(rel)) {
    return rel;
  }
  const base = path.basename(absPath).replace(/[^A-Za-z0-9._-]/g, '_') || 'artifact.json';
  return hasRawPathSensitiveLeak(base) ? 'redacted.json' : base;
}

function sanitizeRunId(rawId, fallbackPrefix = 'el') {
  const raw = String(rawId || '').trim();
  if (!raw) return generateRunId(fallbackPrefix);
  const preCleaned = deepSanitizeString(raw, 64);
  const charsetCleaned = preCleaned.replace(/[^A-Za-z0-9._-]/g, '_').replace(/\.{2,}/g, '_').slice(0, 64);
  if (!charsetCleaned || !/^[A-Za-z0-9]/.test(charsetCleaned) || hasRawPathSensitiveLeak(charsetCleaned)) {
    return generateRunId(fallbackPrefix);
  }
  return charsetCleaned;
}

/**
 * Enforces the hard <= 8192 UTF-8 byte summary cap, writes the full raw JSON artifact
 * atomically via writeAtomicNoFollow to .local/edgelord/<run-id>.json (or validated --out),
 * and scrubs all output through hooks/campaign.js sanitizeText / findSensitiveViolation.
 *
 * @param {object} report
 * @param {object} [options]
 */
function compactSummary(report = {}, options = {}) {
  const src = report && typeof report === 'object' ? report : {};
  const outputFormat = parseOutputFormatFlag(options.format, 'json');
  const maxBytes = Math.max(
    256,
    Math.min(MAX_SUMMARY_BYTES, Math.floor(Number(options.maxBytes) || MAX_SUMMARY_BYTES))
  );

  const id = sanitizeRunId(src.id, src.kind || 'el');
  const seed = normalizeSeed(src.seed);
  const vectorsFired = Math.max(0, Math.floor(Number(src.vectorsFired) || 0));
  const faults = Math.max(0, Math.floor(Number(src.faults) || 0));
  const blockedByShield = Math.max(
    0,
    Math.floor(
      src.blockedByShield !== undefined
        ? Number(src.blockedByShield)
        : Math.max(0, vectorsFired - faults)
    )
  );

  let status = faults > 0 ? 'FAULT' : 'BULLETPROOF';
  if (src.status === 'tool-missing' || src.status === 'dry-run' || src.status === 'FAULT' || src.status === 'BULLETPROOF') {
    status = src.status;
  }

  let rawLogPath = null;
  if (options.writeRawLog !== false) {
    const target = resolveRawLogTarget(id, options);
    const rawJson = JSON.stringify(src, null, 2) + '\n';
    writeAtomicNoFollow(target.absPath, rawJson, 'edgelord raw log', 0o600, target.cwd);
    rawLogPath = formatSafeRawLogPath(target.absPath, target.cwd);
  }

  let rawBytes = 0;
  try {
    rawBytes = Buffer.byteLength(JSON.stringify(src), 'utf8');
  } catch {
    rawBytes = maxBytes + 1;
  }

  const sourceReproducers = Array.isArray(src.minimalReproducers)
    ? src.minimalReproducers
    : Array.isArray(src.faultDetails)
      ? src.faultDetails
      : Array.isArray(src.results)
        ? src.results.filter((r) => r && r.outcome === 'fault').map((r) => ({
          category: r.category,
          vector: r.vector,
          error: r.error,
        }))
        : [];

  let truncated = outputFormat === 'json' ? rawBytes > maxBytes : false;
  const reproducerCap = outputFormat === 'toon' ? MAX_TOON_REPRODUCERS_IN_SUMMARY : MAX_REPRODUCERS_IN_SUMMARY;
  const maxInitialRepros = Math.min(sourceReproducers.length, reproducerCap);
  if (sourceReproducers.length > maxInitialRepros) truncated = true;

  const minimalReproducers = [];
  for (let i = 0; i < maxInitialRepros; i++) {
    const { value, trimmed } = sanitizeReproducerEntry(sourceReproducers[i], MAX_REPRODUCER_PREVIEW_CHARS);
    if (trimmed) truncated = true;
    minimalReproducers.push(value);
  }

  const summary = {
    id,
    seed,
    status,
    vectorsFired,
    faults,
    blockedByShield,
    minimalReproducers,
    rawLogPath,
    truncated,
  };

  // Preserve compact optional fields when relevant (e.g. tool-missing / dry-run / dataset / cargoFuzz).
  if (src.tool) summary.tool = deepSanitizeString(String(src.tool), 48);
  if (src.installHint) summary.installHint = deepSanitizeString(String(src.installHint), 160);
  if (src.reason) summary.reason = deepSanitizeString(String(src.reason), 200);
  if (src.dataset && typeof src.dataset === 'object') {
    summary.dataset = {
      datasetId: deepSanitizeString(String(src.dataset.datasetId || 'adversarial-seclists-blns'), 48),
      slice: deepSanitizeString(String(src.dataset.slice || 'all'), 48),
      source: deepSanitizeString(String(src.dataset.source || 'builtin-fallback'), 32),
      synced: Boolean(src.dataset.synced),
      sampled: Math.max(0, Math.floor(Number(src.dataset.sampled) || 0)),
      ...(src.dataset.fallbackToCorpus ? { fallbackToCorpus: true } : {}),
    };
  }
  if (src.cargoFuzz && typeof src.cargoFuzz === 'object') {
    const cfParsed = src.cargoFuzz.parsed && typeof src.cargoFuzz.parsed === 'object' ? src.cargoFuzz.parsed : null;
    summary.cargoFuzz = {
      status: deepSanitizeString(String(src.cargoFuzz.status || 'unknown'), 32),
      tool: 'cargo-fuzz',
      ...(src.cargoFuzz.installHint ? { installHint: deepSanitizeString(String(src.cargoFuzz.installHint), 120) } : {}),
      ...(src.cargoFuzz.reason ? { reason: deepSanitizeString(String(src.cargoFuzz.reason), 160) } : {}),
      ...(src.cargoFuzz.exitCode !== undefined ? { exitCode: src.cargoFuzz.exitCode } : {}),
      ...(src.cargoFuzz.timedOut ? { timedOut: true } : {}),
      ...(cfParsed && cfParsed.executedRuns !== null ? { executedRuns: cfParsed.executedRuns } : {}),
      ...(cfParsed && cfParsed.crashed ? { crashed: true } : {}),
      ...(cfParsed && cfParsed.crashType ? { crashType: deepSanitizeString(cfParsed.crashType, 120) } : {}),
      ...(cfParsed && cfParsed.crashArtifact ? { crashArtifact: deepSanitizeString(cfParsed.crashArtifact, 96) } : {}),
    };
  }

  const measure = () => Buffer.byteLength(JSON.stringify(summary), 'utf8');

  const enforceByteCap = () => {
    if (measure() <= maxBytes) return;
    summary.truncated = true;

    // Pass 1: progressively shrink reproducer field lengths.
    for (const limit of [128, 64, 32]) {
      if (measure() <= maxBytes) break;
      for (let i = 0; i < summary.minimalReproducers.length; i++) {
        summary.minimalReproducers[i] = sanitizeReproducerEntry(summary.minimalReproducers[i], limit).value;
      }
    }

    // Pass 2: binary-search reproducers prefix length until under budget (O(log N) serializations).
    if (summary.minimalReproducers.length > 0 && measure() > maxBytes) {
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

    // Pass 3: drop optional metadata fields if still over budget.
    for (const optKey of ['cargoFuzz', 'dataset', 'reason', 'installHint', 'tool']) {
      if (measure() <= maxBytes) break;
      delete summary[optKey];
    }

    // Pass 4: cap id and rawLogPath lengths as last resort.
    if (measure() > maxBytes && typeof summary.rawLogPath === 'string') {
      summary.rawLogPath = truncateUtf8(summary.rawLogPath, 64).text;
    }
    if (measure() > maxBytes) {
      summary.id = truncateUtf8(summary.id, 32).text;
    }
  };

  // Progressive trimming loop enforcing hard <= maxBytes UTF-8 cap (JSON mode only;
  // TOON mode caps AFTER TOON encoding via capToonPayload so denser rows fit under 8 KiB).
  if (outputFormat === 'json') {
    enforceByteCap();
  }

  // Final OPSEC sweep across serialized JSON to guarantee zero sensitive leaks.
  const serialized = JSON.stringify(summary);
  if (findSensitiveViolation(serialized, summary)) {
    if (findSensitiveViolation(summary.id)) {
      summary.id = generateRunId('el');
    }
    summary.minimalReproducers = summary.minimalReproducers.map((item) => {
      const s = typeof item === 'string' ? item : JSON.stringify(item);
      if (!findSensitiveViolation(s)) return item;
      if (outputFormat === 'toon' && item && typeof item === 'object' && !Array.isArray(item)) {
        const safeCat = typeof item.category === 'string' && !findSensitiveViolation(item.category)
          ? item.category
          : 'redacted';
        return {
          ...(item.category !== undefined ? { category: safeCat } : {}),
          ...(item.rung !== undefined ? { rung: item.rung } : {}),
          vector: '[redacted]',
          ...(item.detail !== undefined ? { detail: '[redacted]' } : {}),
          ...(item.error !== undefined ? { error: '[redacted]' } : {}),
        };
      }
      return '[redacted]';
    });
    if (summary.rawLogPath && findSensitiveViolation(summary.rawLogPath)) {
      summary.rawLogPath = '.local/edgelord/redacted.json';
    }
    for (const key of ['reason', 'installHint', 'tool']) {
      if (summary[key] && findSensitiveViolation(summary[key])) {
        summary[key] = '[redacted]';
      }
    }
    if (summary.dataset && findSensitiveViolation(JSON.stringify(summary.dataset))) {
      delete summary.dataset;
    }
    if (summary.cargoFuzz && findSensitiveViolation(JSON.stringify(summary.cargoFuzz))) {
      delete summary.cargoFuzz;
    }
    // Re-enforce byte budget in case OPSEC redactions expanded serialized byte length.
    if (outputFormat === 'json') {
      enforceByteCap();
    }
  }

  if (outputFormat === 'toon') {
    summary.minimalReproducers = normalizeReproducersForToon(summary.minimalReproducers);
  }

  return summary;
}

function serializeSummaryToon(summary, maxBytes = MAX_SUMMARY_BYTES) {
  const limit = Math.max(
    256,
    Math.min(MAX_SUMMARY_BYTES, Math.floor(Number(maxBytes) || MAX_SUMMARY_BYTES))
  );
  const src = summary && typeof summary === 'object' ? summary : { status: 'FAULT', truncated: true };
  let out = `${capToonPayload(src, limit - 1)}\n`;
  if (findSensitiveViolation(out, src) || findSecret(out, 'full') || findSourceDlpViolation(out)) {
    const minimal = {
      id: sanitizeRunId(src.id, 'el'),
      status: typeof src.status === 'string' ? deepSanitizeString(src.status, 32) : 'FAULT',
      vectorsFired: Math.max(0, Math.floor(Number(src.vectorsFired) || 0)),
      faults: Math.max(0, Math.floor(Number(src.faults) || 0)),
      truncated: true,
    };
    out = `${capToonPayload(minimal, limit - 1)}\n`;
  }
  return out;
}

module.exports = {
  MAX_SUMMARY_BYTES,
  DEFAULT_SEED,
  DEFAULT_SHRINK_STEPS,
  DEFAULT_DATASET_SAMPLE_LIMIT,
  MAX_DATASET_SAMPLE_LIMIT,
  DANGEROUS_ENV_EXACT,
  CATEGORY_TO_RUNG,
  scrubChildEnv,
  normalizeSeed,
  createSeededRng,
  shrinkFaultInput,
  runRaceStorm,
  runCrashRecoveryChaos,
  runPayloadFuzz,
  parseCargoFuzzOutput,
  runCargoFuzzAdapter,
  compactSummary,
  serializeSummaryToon,
};
