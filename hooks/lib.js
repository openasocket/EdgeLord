'use strict';
// Shared by every edgelord hook: levels, persona (ron|ronica), per-session state, unified $CREW_CONFIG_DIR,
// atomic writes, token budgeting, guard telemetry counters, and hook I/O.
// Zero external dependencies, no network calls, writes only its own state files.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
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
  return safeEnv.CLAUDE_CONFIG_DIR || path.join(getHomeDir(safeEnv), '.claude');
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

let atomicFileNonce = 0;

function atomicWriteFile(targetFile, content, options = { mode: 0o600 }) {
  fs.mkdirSync(path.dirname(targetFile), { recursive: true, mode: 0o700 });
  const tmpFile = `${targetFile}.${process.pid}.${Date.now()}-${++atomicFileNonce}.tmp`;
  fs.writeFileSync(tmpFile, content, options);
  fs.renameSync(tmpFile, targetFile);
}

function defaultLevel(env = process.env) {
  const fromEnv = normalizeLevel(env.EDGELORD_LEVEL);
  if (fromEnv) return fromEnv;
  try {
    const cfg = JSON.parse(fs.readFileSync(path.join(configBase(env), 'edgelord', 'config.json'), 'utf8'));
    return normalizeLevel(cfg.defaultLevel) || DEFAULT_LEVEL;
  } catch {
    return DEFAULT_LEVEL;
  }
}

function defaultPersona(env = process.env) {
  const fromEnv = normalizePersona(env.EDGELORD_PERSONA);
  if (fromEnv) return fromEnv;
  try {
    const cfg = JSON.parse(fs.readFileSync(path.join(configBase(env), 'edgelord', 'config.json'), 'utf8'));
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
      const v = normalizeLevel(fs.readFileSync(file, 'utf8'));
      if (v) return v;
    } catch { /* no state yet */ }
  }
  return defaultLevel(env);
}

function writeLevel(sessionId, level, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, level, { mode: 0o600 });
    fs.renameSync(tmp, file);
  }
  try {
    const dir = stateDir(env);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(dir, '.edgelord-active'), level, { mode: 0o600 });
  } catch { /* best-effort */ }
}

let guardAtomicNonce = 0;

function guardStatsPath(env = process.env) {
  return path.join(stateDir(env), 'guard-stats.json');
}

function recordGuardBlock(sessionId, kind, cwd = process.cwd(), env = process.env) {
  try {
    const file = guardStatsPath(env);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    let data = { total: 0, sessions: {}, projects: {} };
    try { data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* fresh */ }
    data.total = (Number(data.total) || 0) + 1;
    const sid = String(sessionId || 'default');
    const proj = path.basename(path.resolve(cwd || process.cwd())) || 'default';
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;
    if (!data.projects[proj]) data.projects[proj] = { blocks: 0, byKind: {} };
    data.projects[proj].blocks = (Number(data.projects[proj].blocks) || 0) + 1;
    data.projects[proj].byKind[kind] = (Number(data.projects[proj].byKind[kind]) || 0) + 1;
    const tmpFile = `${file}.${process.pid}.${Date.now()}-${++guardAtomicNonce}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(data), { mode: 0o600 });
    fs.renameSync(tmpFile, file);
  } catch { /* best-effort */ }
}

function readGuardStats(env = process.env) {
  try {
    return JSON.parse(fs.readFileSync(guardStatsPath(env), 'utf8'));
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
      try { resolve(JSON.parse(raw.replace(/^\uFEFF/, '') || '{}')); } catch { resolve({}); }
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

function rules(level, persona = DEFAULT_PERSONA) {
  let body;
  try {
    body = fs.readFileSync(SKILL, 'utf8').replace(/^---[\s\S]*?---\s*/, '');
  } catch {
    body = 'If a parser, trust boundary, lock, or prompt template can be broken by a hostile payload, race storm, or boundary escape, break it with an executable reproducer before production traffic does.';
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
