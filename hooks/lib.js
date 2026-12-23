'use strict';
// Shared by every edgelord hook: levels, persona (ron|ronica), per-session state, unified $CREW_CONFIG_DIR,
// atomic writes, token budgeting, guard telemetry counters, and hook I/O.
// Zero external dependencies, no network calls, writes only its own state files.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const {
  assertNoAncestorSymlinks,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
  parsePlainJsonObject,
} = require('../lib/fs-safe');
const {
  CORE_PERSONA_PRIORITIES,
  OFFICIAL_CORE_IDS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  getHomeDir,
  resolveCrewConfigDir,
  getPersonaRegistryDir,
  validatePersonaDescriptor,
  loadRegisteredPersonas,
  getAllKnownPersonas,
  getDynamicPipelineOrder,
  getDynamicStoreFiles,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('./ensemble');

const LEVELS = ['lite', 'full', 'paranoid'];
const DEFAULT_LEVEL = 'full';
const PERSONAS = ['ronica', 'ron'];
const DEFAULT_PERSONA = 'ronica';

function normalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  return v === 'off' || LEVELS.includes(v) ? v : null;
}

function normalizePersona(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ron' || v === 'ronald' || v === 'ruckus-ron' || v === 'ruckus_ron') return 'ron';
  if (v === 'ronica' || v === 'veronica' || v === 'ruckus-ronica' || v === 'ruckus_ronica') return 'ronica';
  return null;
}

function personaDisplayName(persona) {
  return normalizePersona(persona) === 'ron' ? 'Ruckus Ron' : 'Ruckus Ronica';
}

function configBase(env = process.env) {
  const safeEnv = env || process.env;
  return safeEnv.XDG_CONFIG_HOME || path.join(getHomeDir(safeEnv), '.config');
}

function crewConfigDir(env = process.env) {
  return resolveCrewConfigDir(env);
}

function claudeDir(env = process.env) {
  const safeEnv = env || process.env;
  const raw = typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' ? safeEnv.CLAUDE_CONFIG_DIR.trim() : '';
  return raw ? path.resolve(raw) : path.join(getHomeDir(safeEnv), '.claude');
}

function claudeFallbackDirs(env = process.env) {
  const safeEnv = env || process.env;
  const active = path.resolve(claudeDir(safeEnv));
  const defaultRoot = path.resolve(path.join(getHomeDir(safeEnv), '.claude'));
  return active === defaultRoot ? [active] : [active, defaultRoot];
}

function estimateTokens(text) {
  const s = String(text == null ? '' : text);
  return s ? Math.ceil(s.length / 4) : 0;
}

function truncateToTokenBudget(text, maxTokens) {
  const s = String(text == null ? '' : text);
  if (!s || !Number.isFinite(maxTokens) || maxTokens <= 0) return '';
  const maxChars = Math.max(1, Math.floor(maxTokens * 4));
  if (s.length <= maxChars) return s;
  if (maxChars <= 3) return s.slice(0, maxChars);
  return s.slice(0, maxChars - 3).trimEnd() + '...';
}

const MAX_CONFIG_JSON_BYTES = 256 * 1024;
const MAX_STATE_FILE_BYTES = 256 * 1024;
const BLOCKED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function atomicWriteFile(targetFile, content, options = { mode: 0o600 }) {
  const mode = options && typeof options === 'object' && typeof options.mode === 'number'
    ? options.mode
    : 0o600;
  const dir = path.dirname(path.resolve(targetFile));
  assertNoAncestorSymlinks(dir, 'edgelord state dir');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeAtomicNoFollow(targetFile, content, 'edgelord state file', mode);
}

function defaultLevel(env = process.env) {
  const fromEnv = normalizeLevel(env.EDGELORD_LEVEL);
  if (fromEnv) return fromEnv;
  try {
    const raw = readRegularFileBoundedIfExists(
      path.join(configBase(env), 'edgelord', 'config.json'),
      MAX_CONFIG_JSON_BYTES,
      'edgelord config.json'
    );
    if (raw === null) return DEFAULT_LEVEL;
    const cfg = parsePlainJsonObject(raw, 'edgelord config.json');
    return normalizeLevel(cfg.defaultLevel) || DEFAULT_LEVEL;
  } catch {
    return DEFAULT_LEVEL;
  }
}

function defaultPersona(env = process.env) {
  const fromEnv = normalizePersona(env.EDGELORD_PERSONA);
  if (fromEnv) return fromEnv;
  try {
    const raw = readRegularFileBoundedIfExists(
      path.join(configBase(env), 'edgelord', 'config.json'),
      MAX_CONFIG_JSON_BYTES,
      'edgelord config.json'
    );
    if (raw === null) return DEFAULT_PERSONA;
    const cfg = parsePlainJsonObject(raw, 'edgelord config.json');
    return normalizePersona(cfg.defaultPersona) || DEFAULT_PERSONA;
  } catch {
    return DEFAULT_PERSONA;
  }
}

function stateDir(env = process.env) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  return env.EDGELORD_STATE_DIR || path.join(os.tmpdir(), `edgelord-${uid}`);
}

function statePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  const key = createHash('sha256').update(String(sessionId)).digest('hex').slice(0, 32);
  return path.join(stateDir(env), key);
}

function readLevel(sessionId, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    try {
      const raw = readRegularFileBoundedIfExists(file, 4096, 'edgelord level state');
      const v = raw !== null ? normalizeLevel(raw) : null;
      if (v) return v;
    } catch { /* no state yet */ }
  }
  return defaultLevel(env);
}

function writeLevel(sessionId, level, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    atomicWriteFile(file, level, { mode: 0o600 });
  }
  try {
    const dir = stateDir(env);
    atomicWriteFile(path.join(dir, '.edgelord-active'), level, { mode: 0o600 });
  } catch { /* best-effort */ }
}

function guardStatsPath(env = process.env) {
  return path.join(stateDir(env), 'guard-stats.json');
}

function normalizeGuardStatsShape(parsed) {
  if (!isPlainObject(parsed)) {
    return { total: 0, sessions: {}, projects: {} };
  }
  const sessions = isPlainObject(parsed.sessions) ? { ...parsed.sessions } : {};
  const projects = isPlainObject(parsed.projects) ? { ...parsed.projects } : {};
  return {
    total: Number(parsed.total) || 0,
    sessions,
    projects,
  };
}

function recordGuardBlock(sessionId, kind, cwd = process.cwd(), env = process.env) {
  try {
    const file = guardStatsPath(env);
    let data = { total: 0, sessions: {}, projects: {} };
    try {
      const raw = readRegularFileBoundedIfExists(file, MAX_STATE_FILE_BYTES, 'guard-stats.json');
      if (raw !== null) {
        data = normalizeGuardStatsShape(parsePlainJsonObject(raw, 'guard-stats.json'));
      }
    } catch { /* fresh */ }
    data.total = (Number(data.total) || 0) + 1;
    const rawSid = String(sessionId || 'default');
    const sid = BLOCKED_KEYS.has(rawSid) ? 'default' : rawSid;
    const rawProj = path.basename(path.resolve(cwd || process.cwd())) || 'default';
    const proj = BLOCKED_KEYS.has(rawProj) ? 'default' : rawProj;
    const rawKind = String(kind || 'unknown');
    const safeKind = BLOCKED_KEYS.has(rawKind) ? 'unknown' : rawKind;
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;
    if (!isPlainObject(data.projects[proj])) {
      data.projects[proj] = { blocks: 0, byKind: {} };
    }
    if (!isPlainObject(data.projects[proj].byKind)) {
      data.projects[proj].byKind = {};
    }
    data.projects[proj].blocks = (Number(data.projects[proj].blocks) || 0) + 1;
    data.projects[proj].byKind[safeKind] = (Number(data.projects[proj].byKind[safeKind]) || 0) + 1;
    atomicWriteFile(file, JSON.stringify(data), { mode: 0o600 });
  } catch { /* best-effort */ }
}

function readGuardStats(env = process.env) {
  try {
    const raw = readRegularFileBoundedIfExists(guardStatsPath(env), MAX_STATE_FILE_BYTES, 'guard-stats.json');
    if (raw === null) return { total: 0, sessions: {}, projects: {} };
    return normalizeGuardStatsShape(parsePlainJsonObject(raw, 'guard-stats.json'));
  } catch {
    return { total: 0, sessions: {}, projects: {} };
  }
}

const MAX_INPUT = 4 * 1024 * 1024;

function readInput(timeoutMs = 1000) {
  return new Promise((resolve) => {
    let raw = '';
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      try {
        const parsed = JSON.parse(raw.replace(/^\uFEFF/, '') || '{}');
        resolve(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {});
      } catch {
        resolve({});
      }
    };
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => {
      if (raw.length < MAX_INPUT) raw += c.slice(0, MAX_INPUT - raw.length);
      if (raw.length >= MAX_INPUT) finish();
    });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    setTimeout(finish, timeoutMs).unref();
  });
}

function emitContext(event, text) {
  if (!text) return;
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: event, additionalContext: text } }));
}

function emitDeny(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason },
  }));
}

const SKILL = path.join(__dirname, '..', 'skills', 'edgelord', 'SKILL.md');
const SKILL_FALLBACK = 'If a parser, trust boundary, lock, or prompt template can be broken by a hostile payload, race storm, or boundary escape, break it with an executable reproducer before production traffic does.';

function rules(level, persona = DEFAULT_PERSONA) {
  let body = SKILL_FALLBACK;
  try {
    const raw = readRegularFileBoundedIfExists(SKILL, 256 * 1024, 'SKILL.md', path.join(__dirname, '..'));
    if (raw !== null) {
      body = raw.replace(/\r\n/g, '\n').replace(/^---[\s\S]{0,16384}?---\s*/, '');
    }
  } catch {
    body = SKILL_FALLBACK;
  }
  const display = personaDisplayName(persona);
  return `EDGELORD MODE ACTIVE (${display}), level: ${level}. Switch: /edgelord|/ruckus|/ronnie [lite|full|paranoid|off].\n\n${body.trim()}`;
}

module.exports = {
  LEVELS,
  DEFAULT_LEVEL,
  PERSONAS,
  DEFAULT_PERSONA,
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  defaultLevel,
  defaultPersona,
  stateDir,
  statePath,
  readLevel,
  writeLevel,
  configBase,
  crewConfigDir,
  resolveCrewConfigDir,
  getPersonaRegistryDir,
  claudeDir,
  claudeFallbackDirs,
  estimateTokens,
  truncateToTokenBudget,
  atomicWriteFile,
  recordGuardBlock,
  readGuardStats,
  readInput,
  emitContext,
  emitDeny,
  rules,
  CORE_PERSONA_PRIORITIES,
  OFFICIAL_CORE_IDS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  getHomeDir,
  validatePersonaDescriptor,
  loadRegisteredPersonas,
  getAllKnownPersonas,
  getDynamicPipelineOrder,
  getDynamicStoreFiles,
  detectCrewEnsemble,
  formatEnsembleRules,
};
