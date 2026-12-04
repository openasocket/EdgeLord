'use strict';
// Configurable tri-state tooling integration for SlopTimize (`st`) and RustyGraphify graph navigation.
// Modes: 'auto' | 'enabled' | 'disabled' (default 'auto').
// Zero external dependencies, pure stdlib, fail-closed validation, symlink-safe atomic persistence.

const fs = require('fs');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeAtomicNoFollow,
  parsePlainJsonObject,
} = require('../lib/fs-safe');
const { getHomeDir, resolveCrewConfigDir } = require('./ensemble');

const VALID_TOOLING_MODES = new Set(['auto', 'enabled', 'disabled']);
const MAX_CONFIG_BYTES = 65536;
const MAX_REGISTRY_BYTES = 512 * 1024;
const MAX_PROMPT_BYTES = 65536;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const SAFE_BINARY_NAME_RE = /^[a-zA-Z0-9._-]+$/;
const ALLOWED_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);
const DEFAULT_WIN_PATHEXT = ['.exe', '.cmd', '.bat'];

function resolveWindowsPathExts(pathext) {
  if (typeof pathext !== 'string' || !pathext.trim()) {
    return [...DEFAULT_WIN_PATHEXT];
  }
  const filtered = [];
  for (const part of pathext.split(';')) {
    const trimmed = part.trim().toLowerCase();
    if (!trimmed) continue;
    const ext = trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
    if (!ALLOWED_WIN_PATHEXT.has(ext)) continue;
    if (!filtered.includes(ext)) filtered.push(ext);
  }
  return filtered.length > 0 ? filtered : [...DEFAULT_WIN_PATHEXT];
}

function normalizeToolingMode(raw, flagName = 'tooling mode', opts = {}) {
  const allowEmpty = opts.allowEmpty !== false;
  if (raw === undefined || raw === null || raw === '') {
    if (allowEmpty) return 'auto';
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  if (typeof raw !== 'string' && typeof raw !== 'boolean' && typeof raw !== 'number') {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  const normalized = String(raw).trim().toLowerCase();
  if (!normalized) {
    if (allowEmpty) return 'auto';
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  if (normalized === 'true' || normalized === 'on' || normalized === '1' || normalized === 'yes') {
    return 'enabled';
  }
  if (normalized === 'false' || normalized === 'off' || normalized === '0' || normalized === 'no') {
    return 'disabled';
  }
  if (!VALID_TOOLING_MODES.has(normalized)) {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  return normalized;
}

function tryNormalizeToolingMode(raw) {
  try {
    return normalizeToolingMode(raw, 'tooling mode', { allowEmpty: false });
  } catch {
    return null;
  }
}

function validatePromptFilePath(candidate) {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return null;
  if (!/\.md$/i.test(trimmed)) return null;
  const resolved = path.resolve(trimmed);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile() || st.size <= 0 || st.size > MAX_PROMPT_BYTES) {
      return null;
    }
    return resolved;
  } catch {
    return null;
  }
}

function getStandaloneConfigPath(env = process.env) {
  const safeEnv = env || process.env;
  const base = safeEnv.XDG_CONFIG_HOME || path.join(getHomeDir(safeEnv), '.config');
  return path.join(base, 'edgelord', 'config.json');
}

function readJsonFileBoundedNoFollow(filePath, maxBytes) {
  try {
    const raw = readRegularFileBounded(filePath, maxBytes, 'tooling JSON');
    if (!raw || Buffer.byteLength(raw, 'utf8') <= 0) return null;
    return parsePlainJsonObject(raw, 'tooling JSON');
  } catch {
    return null;
  }
}

function readCrewRegistryTooling(env = process.env) {
  const registryFile = path.join(resolveCrewConfigDir(env), 'registry.json');
  const reg = readJsonFileBoundedNoFollow(registryFile, MAX_REGISTRY_BYTES);
  if (!reg || !reg.executiveModel || typeof reg.executiveModel !== 'object') {
    return {
      sloptimize: null,
      graphNavigation: null,
      sloptimizePromptPath: null,
      graphNavigationPromptPath: null,
    };
  }
  const execModel = reg.executiveModel;
  const integ = execModel.toolingIntegration && typeof execModel.toolingIntegration === 'object'
    ? execModel.toolingIntegration
    : {};
  return {
    sloptimize: tryNormalizeToolingMode(integ.sloptimize),
    graphNavigation: tryNormalizeToolingMode(integ.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(integ.sloptimizePromptPath || execModel.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(
      integ.graphNavigationPromptPath || execModel.graphNavigationPromptPath
    ),
  };
}

function readStandaloneToolingConfig(env = process.env) {
  const cfg = readJsonFileBoundedNoFollow(getStandaloneConfigPath(env), MAX_CONFIG_BYTES);
  const t = cfg && cfg.tooling && typeof cfg.tooling === 'object' && !Array.isArray(cfg.tooling)
    ? cfg.tooling
    : null;
  if (!t) {
    return {
      sloptimize: null,
      graphNavigation: null,
      sloptimizePromptPath: null,
      graphNavigationPromptPath: null,
    };
  }
  return {
    sloptimize: tryNormalizeToolingMode(t.sloptimize),
    graphNavigation: tryNormalizeToolingMode(t.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(t.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(t.graphNavigationPromptPath),
  };
}

function resolveInstallerToolingOptions(options = {}) {
  const env = options.env || process.env;
  const reg = readCrewRegistryTooling(env);

  let sloptimize;
  if (options.sloptimizeMode !== undefined) {
    sloptimize = normalizeToolingMode(options.sloptimizeMode, '--sloptimize', { allowEmpty: false });
  } else if (env && env.CREW_SLOPTIMIZE_MODE !== undefined && env.CREW_SLOPTIMIZE_MODE !== '') {
    sloptimize = normalizeToolingMode(env.CREW_SLOPTIMIZE_MODE, 'CREW_SLOPTIMIZE_MODE', { allowEmpty: false });
  } else if (env && String(env.ST_DISABLED || '').trim() === '1') {
    sloptimize = 'disabled';
  } else if (reg.sloptimize) {
    sloptimize = reg.sloptimize;
  } else {
    sloptimize = 'auto';
  }

  let graphNavigation;
  if (options.graphNavigationMode !== undefined) {
    graphNavigation = normalizeToolingMode(options.graphNavigationMode, '--graph-nav', { allowEmpty: false });
  } else if (env && env.CREW_GRAPH_NAVIGATION_MODE !== undefined && env.CREW_GRAPH_NAVIGATION_MODE !== '') {
    graphNavigation = normalizeToolingMode(
      env.CREW_GRAPH_NAVIGATION_MODE,
      'CREW_GRAPH_NAVIGATION_MODE',
      { allowEmpty: false }
    );
  } else if (reg.graphNavigation) {
    graphNavigation = reg.graphNavigation;
  } else {
    graphNavigation = 'auto';
  }

  const sloptimizePromptPath =
    validatePromptFilePath(options.sloptimizePromptPath) ||
    validatePromptFilePath(env && env.CREW_SLOPTIMIZE_PROMPT) ||
    reg.sloptimizePromptPath ||
    null;

  const graphNavigationPromptPath =
    validatePromptFilePath(options.graphNavigationPromptPath) ||
    validatePromptFilePath(env && env.CREW_GRAPH_NAVIGATION_PROMPT) ||
    reg.graphNavigationPromptPath ||
    null;

  return {
    sloptimize,
    graphNavigation,
    sloptimizePromptPath,
    graphNavigationPromptPath,
  };
}

function persistStandaloneToolingConfig(tooling, opts = {}) {
  const env = opts.env || process.env;
  const dryRun = Boolean(opts.dryRun);
  const configFile = getStandaloneConfigPath(env);
  const configDir = path.dirname(configFile);

  const normalized = {
    sloptimize: normalizeToolingMode(tooling && tooling.sloptimize, '--sloptimize', { allowEmpty: false }),
    graphNavigation: normalizeToolingMode(tooling && tooling.graphNavigation, '--graph-nav', { allowEmpty: false }),
    sloptimizePromptPath: validatePromptFilePath(tooling && tooling.sloptimizePromptPath) || null,
    graphNavigationPromptPath: validatePromptFilePath(tooling && tooling.graphNavigationPromptPath) || null,
  };

  if (dryRun) {
    return {
      configFile,
      tooling: normalized,
      written: false,
    };
  }

  assertNoAncestorSymlinks(configFile, 'edgelord config.json');
  assertNotSymlinkIfExists(path.dirname(configDir), 'config base dir');
  assertNotSymlinkIfExists(configDir, 'edgelord config dir');
  assertNotSymlinkIfExists(configFile, 'edgelord config.json');

  const existing = readJsonFileBoundedNoFollow(configFile, MAX_CONFIG_BYTES) || {};
  const merged = {};
  for (const [k, v] of Object.entries(existing)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    merged[k] = v;
  }
  merged.tooling = normalized;

  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  writeAtomicNoFollow(configFile, JSON.stringify(merged, null, 2) + '\n', 'edgelord config.json', 0o600);

  return {
    configFile,
    tooling: normalized,
    written: true,
  };
}

function findExecutableOnPath(binaryName, env = process.env) {
  if (typeof binaryName !== 'string' || !SAFE_BINARY_NAME_RE.test(binaryName)) return null;
  const safeEnv = env || process.env;
  const rawPath = typeof safeEnv.PATH === 'string' ? safeEnv.PATH : '';
  if (!rawPath) return null;

  const isWin = process.platform === 'win32';
  const pathSep = isWin ? ';' : ':';
  const dirs = rawPath.split(pathSep).filter(Boolean);
  const exts = isWin ? resolveWindowsPathExts(safeEnv.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function isRegularNonSymlinkFile(filePath, requireNonEmpty = false) {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    return requireNonEmpty ? st.size > 0 : true;
  } catch {
    return false;
  }
}

function isNonSymlinkFileOrDir(targetPath) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) return false;
    return st.isFile() || st.isDirectory();
  } catch {
    return false;
  }
}

function probeToolingEnvironment(cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const stPath = findExecutableOnPath('st', safeEnv);
  const rustygraphifyPath = findExecutableOnPath('rustygraphify', safeEnv);
  const localGraphPath = cwd ? path.join(cwd, 'rustygraphify-out', 'graph.json') : null;
  const localGraphExists = Boolean(localGraphPath && isRegularNonSymlinkFile(localGraphPath, true));
  const sloptimizeMarker = cwd ? path.join(cwd, '.sloptimize') : null;
  const slopServerConfigured = Boolean(
    (typeof safeEnv.SLOP_SERVER_URL === 'string' && safeEnv.SLOP_SERVER_URL.trim()) ||
    (sloptimizeMarker && isNonSymlinkFileOrDir(sloptimizeMarker))
  );

  return {
    stAvailable: Boolean(stPath),
    stPath,
    rustygraphifyAvailable: Boolean(rustygraphifyPath),
    rustygraphifyPath,
    localGraphExists,
    localGraphPath: localGraphExists ? localGraphPath : null,
    slopServerConfigured,
  };
}

function resolveRuntimeToolingPolicy(cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const standaloneCfg = readStandaloneToolingConfig(safeEnv);
  const registryCfg = readCrewRegistryTooling(safeEnv);
  const probe = probeToolingEnvironment(cwd, safeEnv);

  const stDisabledEnv = String(safeEnv.ST_DISABLED || '').trim() === '1';
  const envSlopEnabledFlag = String(safeEnv.CREW_SLOPTIMIZE_ENABLED || '').trim();
  const envGraphEnabledFlag = String(safeEnv.CREW_GRAPH_NAVIGATION_ENABLED || '').trim();

  let sloptimizeMode;
  if (stDisabledEnv || envSlopEnabledFlag === '0') {
    sloptimizeMode = 'disabled';
  } else {
    sloptimizeMode =
      tryNormalizeToolingMode(safeEnv.CREW_SLOPTIMIZE_MODE) ||
      (envSlopEnabledFlag === '1' ? 'enabled' : null) ||
      standaloneCfg.sloptimize ||
      registryCfg.sloptimize ||
      'auto';
  }

  let graphNavigationMode;
  if (envGraphEnabledFlag === '0') {
    graphNavigationMode = 'disabled';
  } else {
    graphNavigationMode =
      tryNormalizeToolingMode(safeEnv.CREW_GRAPH_NAVIGATION_MODE) ||
      (envGraphEnabledFlag === '1' ? 'enabled' : null) ||
      standaloneCfg.graphNavigation ||
      registryCfg.graphNavigation ||
      'auto';
  }

  const sloptimizeActive = !stDisabledEnv && sloptimizeMode !== 'disabled' && probe.stAvailable;
  const graphNavigationActive =
    graphNavigationMode !== 'disabled' &&
    (probe.stAvailable || probe.rustygraphifyAvailable) &&
    (probe.localGraphExists || probe.slopServerConfigured);

  const resolvedSloptimizePrompt =
    validatePromptFilePath(safeEnv.CREW_SLOPTIMIZE_PROMPT) ||
    standaloneCfg.sloptimizePromptPath ||
    registryCfg.sloptimizePromptPath ||
    null;

  const resolvedGraphPrompt =
    validatePromptFilePath(safeEnv.CREW_GRAPH_NAVIGATION_PROMPT) ||
    standaloneCfg.graphNavigationPromptPath ||
    registryCfg.graphNavigationPromptPath ||
    null;

  return {
    sloptimize: {
      mode: sloptimizeMode,
      active: sloptimizeActive,
      stDisabled: stDisabledEnv,
      stAvailable: probe.stAvailable,
      prefixShellCommands: sloptimizeActive,
      promptPath: sloptimizeActive ? resolvedSloptimizePrompt : null,
    },
    graphNavigation: {
      mode: graphNavigationMode,
      active: graphNavigationActive,
      rustygraphifyAvailable: probe.rustygraphifyAvailable,
      localGraphExists: probe.localGraphExists,
      slopServerConfigured: probe.slopServerConfigured,
      promptPath: graphNavigationActive ? resolvedGraphPrompt : null,
    },
    probe,
  };
}

function loadLazyToolingPrompt(kind, cwd = process.cwd(), env = process.env) {
  if (kind !== 'sloptimize' && kind !== 'graph-navigation') {
    return { active: false, loaded: false, promptPath: null, content: null, reason: 'invalid_kind' };
  }
  const policy = resolveRuntimeToolingPolicy(cwd, env);
  const section = kind === 'sloptimize' ? policy.sloptimize : policy.graphNavigation;
  if (!section.active) {
    return { active: false, loaded: false, promptPath: null, content: null, reason: 'inactive_or_disabled' };
  }
  const validatedPath = validatePromptFilePath(section.promptPath);
  if (!validatedPath) {
    return { active: true, loaded: false, promptPath: null, content: null, reason: 'prompt_unavailable' };
  }
  try {
    const content = readRegularFileBounded(validatedPath, MAX_PROMPT_BYTES, 'tooling prompt');
    if (!content) {
      return { active: true, loaded: false, promptPath: null, content: null, reason: 'prompt_unavailable' };
    }
    return { active: true, loaded: true, promptPath: validatedPath, content, reason: 'ok' };
  } catch {
    return { active: true, loaded: false, promptPath: null, content: null, reason: 'read_failed' };
  }
}

function formatShellCommand(command, cwd = process.cwd(), env = process.env) {
  const raw = String(command || '').trim();
  if (!raw) return '';
  const policy = resolveRuntimeToolingPolicy(cwd, env);
  if (!policy.sloptimize.prefixShellCommands) return raw;
  if (/^(?:st\s+|ST_DISABLED=1\s+)/.test(raw)) return raw;
  return `st ${raw}`;
}

function formatToolingContext(cwd = process.cwd(), env = process.env) {
  const policy = resolveRuntimeToolingPolicy(cwd, env);
  const stPart = policy.sloptimize.active
    ? `st=active(${policy.sloptimize.mode}; prefix cmds with st; lazy-load $CREW_SLOPTIMIZE_PROMPT)`
    : policy.sloptimize.mode === 'disabled' || policy.sloptimize.stDisabled
      ? 'st=disabled(ordinary cmds; zero st prefixing)'
      : 'st=inactive(st absent; ordinary cmds; zero st prefixing)';

  const graphPart = policy.graphNavigation.active
    ? `graph-nav=active(${policy.graphNavigation.mode}; lazy-load $CREW_GRAPH_NAVIGATION_PROMPT)`
    : policy.graphNavigation.mode === 'disabled'
      ? 'graph-nav=disabled(rg/reads)'
      : 'graph-nav=inactive(rg/reads)';

  return `Tooling: ${stPart} · ${graphPart}`;
}

module.exports = {
  VALID_TOOLING_MODES,
  normalizeToolingMode,
  tryNormalizeToolingMode,
  validatePromptFilePath,
  getStandaloneConfigPath,
  readCrewRegistryTooling,
  readStandaloneToolingConfig,
  resolveInstallerToolingOptions,
  persistStandaloneToolingConfig,
  resolveWindowsPathExts,
  findExecutableOnPath,
  probeToolingEnvironment,
  resolveRuntimeToolingPolicy,
  loadLazyToolingPrompt,
  formatShellCommand,
  formatToolingContext,
};
