'use strict';
// Configurable tri-state tooling integration for SlopTimize (`st`) and CrewGraph (`crew-graph`)
// graph navigation with Option A solo-to-CrewFlashMob ownership handoff.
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
const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_GRAPH_READ_BYTES = 8 * 1024 * 1024;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const SAFE_BINARY_NAME_RE = /^[a-zA-Z0-9._-]+$/;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ALLOWED_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);
const DEFAULT_WIN_PATHEXT = ['.exe', '.cmd', '.bat'];

const CREW_GRAPH_BINARY = 'crew-graph';
const CREW_GRAPH_REPO_URL = 'https://github.com/openasocket/crew-graph';
const FLASHMOB_OWNER = 'crew-flashmob';
const PERSONA_GRAPH_OWNER = 'edgelord';

const CREW_GRAPH_REL_PATH = path.join('.crew', 'graph.json');
const LEGACY_PROPELLER_GRAPH_REL_PATH = path.join('.propellerhead-graph', 'graph.json');
const LEGACY_RUSTY_GRAPH_REL_PATH = path.join('rustygraphify-out', 'graph.json');
const GRAPH_CANDIDATE_SPECS = Object.freeze([
  Object.freeze({ relPath: '.crew/graph.json', osRelPath: CREW_GRAPH_REL_PATH, sourceKind: 'crew-graph' }),
  Object.freeze({ relPath: '.propellerhead-graph/graph.json', osRelPath: LEGACY_PROPELLER_GRAPH_REL_PATH, sourceKind: 'propeller-graph' }),
  Object.freeze({ relPath: 'rustygraphify-out/graph.json', osRelPath: LEGACY_RUSTY_GRAPH_REL_PATH, sourceKind: 'rustygraphify' }),
]);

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

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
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

function resolveStopDirForConfig(configDir, env = process.env) {
  const home = getHomeDir(env);
  if (!home) return path.dirname(configDir);
  const resolvedHome = path.resolve(home);
  const resolvedCfg = path.resolve(configDir);
  if (resolvedCfg === resolvedHome || resolvedCfg.startsWith(`${resolvedHome}${path.sep}`)) {
    return resolvedHome;
  }
  return path.dirname(resolvedCfg);
}

/**
 * Read `$CREW_CONFIG_DIR/graph-owner.json` fail-closed on symlinks via `lstatSync`.
 * Throws if `$CREW_CONFIG_DIR/graph-owner.json` or its ancestor inside the config root is a symlink.
 */
function readGraphOwner(env = process.env, crewConfigDir = null) {
  const safeEnv = env || process.env;
  const configDir = crewConfigDir ? path.resolve(crewConfigDir) : resolveCrewConfigDir(safeEnv);
  const ownerPath = path.join(configDir, 'graph-owner.json');
  const stopDir = resolveStopDirForConfig(configDir, safeEnv);

  assertNoAncestorSymlinks(ownerPath, 'graph-owner.json', stopDir);
  const st = assertNotSymlinkIfExists(ownerPath, 'graph-owner.json');
  if (!st || !st.isFile()) {
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: '.crew/graph.json',
      repoUrl: CREW_GRAPH_REPO_URL,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }

  let parsed = null;
  try {
    const raw = readRegularFileBounded(ownerPath, MAX_OWNER_FILE_BYTES, 'graph-owner.json', stopDir);
    parsed = parsePlainJsonObject(raw, 'graph-owner.json');
  } catch {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: '.crew/graph.json',
      repoUrl: CREW_GRAPH_REPO_URL,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  const owner = parsed && isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  return {
    exists: true,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    version: typeof parsed.version === 'string' ? parsed.version : null,
    binary: typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
    storePath: typeof parsed.storePath === 'string' ? parsed.storePath : '.crew/graph.json',
    repoUrl: typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
  };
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

function isRegularExecutableNoSymlink(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim() || CONTROL_CHAR_RE.test(filePath)) {
    return false;
  }
  try {
    const resolved = path.resolve(filePath);
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (process.platform !== 'win32') {
      fs.accessSync(resolved, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate `crew-graph` on `PATH` or standard user bin directories (`$CREW_CONFIG_DIR/bin`,
 * `~/.local/bin`, `~/.cargo/bin`) with symlink-safe checks. Respects explicit `PATH=""`.
 */
function findCrewGraphExecutable(env = process.env) {
  const safeEnv = env || process.env;
  if (Object.prototype.hasOwnProperty.call(safeEnv, 'PATH') && safeEnv.PATH === '') {
    return null;
  }
  const fromPath = findExecutableOnPath(CREW_GRAPH_BINARY, safeEnv);
  if (fromPath) return fromPath;

  const isWin = process.platform === 'win32';
  const binNames = isWin ? ['crew-graph.exe', 'crew-graph'] : ['crew-graph'];
  const candidateDirs = [];
  try {
    candidateDirs.push(path.join(resolveCrewConfigDir(safeEnv), 'bin'));
  } catch {
    // ignore
  }
  const home = getHomeDir(safeEnv);
  if (home) {
    candidateDirs.push(path.join(home, '.local', 'bin'));
    candidateDirs.push(path.join(home, '.cargo', 'bin'));
  }

  for (const dir of candidateDirs) {
    for (const binName of binNames) {
      const candidate = path.join(dir, binName);
      if (isRegularExecutableNoSymlink(candidate)) {
        return path.resolve(candidate);
      }
    }
  }
  return null;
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

/**
 * Discover a local code-graph JSON store in strict precedence order:
 *   1. `.crew/graph.json` (`crew-graph`, primary)
 *   2. `.propellerhead-graph/graph.json` (`propeller-graph`, read-only legacy fallback)
 *   3. `rustygraphify-out/graph.json` (`rustygraphify`, read-only legacy fallback)
 * Rejects symlinked directories and symlinked graph files fail-closed.
 */
function discoverLocalCodeGraph(cwd = process.cwd()) {
  if (!cwd) return null;
  const resolvedCwd = path.resolve(cwd);
  for (const spec of GRAPH_CANDIDATE_SPECS) {
    const fullPath = path.join(resolvedCwd, spec.osRelPath);
    try {
      assertNoAncestorSymlinks(fullPath, spec.relPath, resolvedCwd);
    } catch {
      continue;
    }
    if (isRegularNonSymlinkFile(fullPath, true)) {
      return {
        fullPath,
        relPath: spec.relPath,
        sourceKind: spec.sourceKind,
      };
    }
  }
  return null;
}

/**
 * Parse a code-graph JSON file read-only with bounded symlink-safe I/O.
 * Supports `crew.code-graph.v1` and `propellerhead.code-graph.v1` (`nodes[].file`, `nodes[].id`,
 * `edges[].from`, `edges[].to`, optional `summary`/`owner`) plus legacy `edges[].source/target`.
 */
function parseCodeGraph(graphPath, options = {}) {
  const maxBytes = Number.isInteger(options.maxBytes) && options.maxBytes > 0
    ? Math.min(options.maxBytes, MAX_GRAPH_READ_BYTES)
    : MAX_GRAPH_READ_BYTES;
  const stopDir = options.repoRoot ? path.resolve(options.repoRoot) : null;
  const resolvedGraphPath = path.resolve(graphPath);

  assertNoAncestorSymlinks(resolvedGraphPath, 'graph file', stopDir);
  const raw = readRegularFileBounded(resolvedGraphPath, maxBytes, 'graph file', stopDir);
  const parsed = parsePlainJsonObject(raw, 'graph file');

  const rawNodes = Array.isArray(parsed.nodes) ? parsed.nodes : [];
  const nodes = [];
  for (const n of rawNodes) {
    if (!n || typeof n !== 'object' || Array.isArray(n)) continue;
    const file = typeof n.file === 'string' && n.file.trim()
      ? n.file.trim()
      : (typeof n.id === 'string' && n.id.trim() ? n.id.trim() : '');
    const id = typeof n.id === 'string' && n.id.trim() ? n.id.trim() : file;
    if (!id && !file) continue;
    nodes.push({
      id,
      file,
      language: typeof n.language === 'string' ? n.language : null,
    });
  }

  const rawEdges = Array.isArray(parsed.edges)
    ? parsed.edges
    : (Array.isArray(parsed.links) ? parsed.links : []);
  const edges = [];
  for (const e of rawEdges) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) continue;
    const from = typeof e.from === 'string' && e.from.trim()
      ? e.from.trim()
      : (typeof e.source === 'string' ? e.source.trim() : '');
    const to = typeof e.to === 'string' && e.to.trim()
      ? e.to.trim()
      : (typeof e.target === 'string' ? e.target.trim() : '');
    if (!from || !to || from === to) continue;
    edges.push({
      from,
      to,
      source: from,
      target: to,
      relation: typeof e.relation === 'string' && e.relation.trim() ? e.relation.trim() : 'imports',
    });
  }

  const schema = typeof parsed.schema === 'string' ? parsed.schema : null;
  const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  const summary = parsed.summary && typeof parsed.summary === 'object' && !Array.isArray(parsed.summary)
    ? parsed.summary
    : (parsed.stats && typeof parsed.stats === 'object' && !Array.isArray(parsed.stats) ? parsed.stats : null);

  let sourceKind = 'rustygraphify';
  if (schema === 'crew.code-graph.v1' || resolvedGraphPath.includes(`${path.sep}.crew${path.sep}`)) {
    sourceKind = 'crew-graph';
  } else if (
    (schema && schema.startsWith('propellerhead.')) ||
    resolvedGraphPath.includes(`${path.sep}.propellerhead-graph${path.sep}`)
  ) {
    sourceKind = 'propeller-graph';
  }

  return {
    graphPath: resolvedGraphPath,
    schema,
    owner,
    sourceKind,
    nodes,
    edges,
    summary,
  };
}

function readLocalCodeGraph(cwd = process.cwd(), options = {}) {
  const discovered = discoverLocalCodeGraph(cwd);
  if (!discovered) return null;
  const parsed = parseCodeGraph(discovered.fullPath, { ...options, repoRoot: cwd });
  return {
    ...parsed,
    relPath: discovered.relPath,
    sourceKind: parsed.sourceKind || discovered.sourceKind,
  };
}

function readRepoGraphOwner(cwd) {
  if (!cwd) return null;
  const resolvedCwd = path.resolve(cwd);
  const crewGraphPath = path.join(resolvedCwd, CREW_GRAPH_REL_PATH);
  try {
    assertNoAncestorSymlinks(crewGraphPath, '.crew/graph.json', resolvedCwd);
    if (!isRegularNonSymlinkFile(crewGraphPath, true)) return null;
    const raw = readRegularFileBounded(crewGraphPath, MAX_GRAPH_READ_BYTES, '.crew/graph.json', resolvedCwd);
    const parsed = parsePlainJsonObject(raw, '.crew/graph.json');
    return isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  } catch {
    return null;
  }
}

function hasCanonicalCrewGraph(cwd) {
  if (!cwd) return false;
  const resolvedCwd = path.resolve(cwd);
  const crewGraphPath = path.join(resolvedCwd, CREW_GRAPH_REL_PATH);
  try {
    assertNoAncestorSymlinks(crewGraphPath, '.crew/graph.json', resolvedCwd);
    return isRegularNonSymlinkFile(crewGraphPath, true);
  } catch {
    return false;
  }
}

/**
 * Resolve Option A graph ownership state across `$CREW_CONFIG_DIR/graph-owner.json`
 * and local `.crew/graph.json`.
 */
function resolveGraphOwnership(cwd = process.cwd(), env = process.env, options = {}) {
  const safeEnv = env || process.env;
  let globalOwner;
  let symlinkRejected = false;
  try {
    globalOwner = readGraphOwner(safeEnv, options.crewConfigDir || null);
  } catch (err) {
    if (options.strictSymlink) throw err;
    symlinkRejected = true;
    globalOwner = {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: '.crew/graph.json',
      repoUrl: CREW_GRAPH_REPO_URL,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      symlinkRejected: true,
    };
  }

  const hasGraph = hasCanonicalCrewGraph(cwd);
  const repoOwner = hasGraph ? readRepoGraphOwner(cwd) : null;
  const ownedByFlashmob = Boolean(globalOwner.ownedByFlashmob || repoOwner === FLASHMOB_OWNER);
  const effectiveOwner = ownedByFlashmob
    ? FLASHMOB_OWNER
    : (globalOwner.owner || repoOwner || PERSONA_GRAPH_OWNER);
  const flashmobSubcommand = hasGraph ? 'refresh' : 'build';
  const flashmobDisplay = `crew-flashmob graph ${flashmobSubcommand}`;

  return {
    owner: effectiveOwner,
    ownedByFlashmob,
    readOnly: ownedByFlashmob,
    symlinkRejected,
    globalOwner,
    repoOwner,
    hasCanonicalGraph: hasGraph,
    buildCommand: ownedByFlashmob
      ? flashmobDisplay
      : `crew-graph build --json --owner ${PERSONA_GRAPH_OWNER} --respect-owner`,
    delegateCommand: ownedByFlashmob ? flashmobDisplay : null,
  };
}

/**
 * Return the safe command + argv array for building/refreshing `.crew/graph.json`.
 * Yields writes to `crew-flashmob graph build` (when `.crew/graph.json` is missing)
 * or `crew-flashmob graph refresh` (when present) when CrewFlashMob owns the graph;
 * passes `--owner edgelord --respect-owner` in solo persona mode.
 */
function buildCrewGraphCommand(cwd = process.cwd(), env = process.env, options = {}) {
  const ownership = resolveGraphOwnership(cwd, env, options);
  if (ownership.ownedByFlashmob) {
    const subcommand = ownership.hasCanonicalGraph ? 'refresh' : 'build';
    return {
      delegate: true,
      readOnly: true,
      owner: FLASHMOB_OWNER,
      command: 'crew-flashmob',
      args: ['graph', subcommand],
      display: `crew-flashmob graph ${subcommand}`,
    };
  }
  return {
    delegate: false,
    readOnly: false,
    owner: PERSONA_GRAPH_OWNER,
    command: CREW_GRAPH_BINARY,
    args: ['build', '--json', '--owner', PERSONA_GRAPH_OWNER, '--respect-owner'],
    display: `crew-graph build --json --owner ${PERSONA_GRAPH_OWNER} --respect-owner`,
  };
}

function probeToolingEnvironment(cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const stPath = findExecutableOnPath('st', safeEnv);
  const crewGraphPath = findCrewGraphExecutable(safeEnv);
  const propellerGraphPath = findExecutableOnPath('propeller-graph', safeEnv);
  const rustygraphifyPath = findExecutableOnPath('rustygraphify', safeEnv);
  const discoveredGraph = discoverLocalCodeGraph(cwd);
  const localGraphExists = Boolean(discoveredGraph);
  const localGraphPath = discoveredGraph ? discoveredGraph.fullPath : null;
  const sloptimizeMarker = cwd ? path.join(cwd, '.sloptimize') : null;
  const slopServerConfigured = Boolean(
    (typeof safeEnv.SLOP_SERVER_URL === 'string' && safeEnv.SLOP_SERVER_URL.trim()) ||
    (sloptimizeMarker && isNonSymlinkFileOrDir(sloptimizeMarker))
  );
  const ownership = resolveGraphOwnership(cwd, safeEnv);

  return {
    stAvailable: Boolean(stPath),
    stPath,
    crewGraphAvailable: Boolean(crewGraphPath),
    crewGraphPath,
    propellerGraphAvailable: Boolean(propellerGraphPath),
    propellerGraphPath,
    rustygraphifyAvailable: Boolean(rustygraphifyPath),
    rustygraphifyPath,
    localGraphExists,
    localGraphPath,
    localGraphRelPath: discoveredGraph ? discoveredGraph.relPath : null,
    localGraphSource: discoveredGraph ? discoveredGraph.sourceKind : null,
    graphOwner: ownership.owner,
    ownedByFlashmob: ownership.ownedByFlashmob,
    slopServerConfigured,
  };
}

function resolveRuntimeToolingPolicy(cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const standaloneCfg = readStandaloneToolingConfig(safeEnv);
  const registryCfg = readCrewRegistryTooling(safeEnv);
  const probe = probeToolingEnvironment(cwd, safeEnv);
  const ownership = resolveGraphOwnership(cwd, safeEnv);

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
    (probe.stAvailable || probe.crewGraphAvailable || probe.propellerGraphAvailable || probe.rustygraphifyAvailable) &&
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
      crewGraphAvailable: probe.crewGraphAvailable,
      propellerGraphAvailable: probe.propellerGraphAvailable,
      rustygraphifyAvailable: probe.rustygraphifyAvailable,
      localGraphExists: probe.localGraphExists,
      localGraphPath: probe.localGraphPath,
      localGraphRelPath: probe.localGraphRelPath,
      localGraphSource: probe.localGraphSource,
      owner: ownership.owner,
      ownedByFlashmob: ownership.ownedByFlashmob,
      readOnly: ownership.readOnly,
      buildCommand: ownership.buildCommand,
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

  const ownerNote = policy.graphNavigation.ownedByFlashmob ? '; owner=crew-flashmob(ro)' : '';
  const graphPart = policy.graphNavigation.active
    ? `graph-nav=active(${policy.graphNavigation.mode}; lazy-load $CREW_GRAPH_NAVIGATION_PROMPT${ownerNote})`
    : policy.graphNavigation.mode === 'disabled'
      ? 'graph-nav=disabled(rg/reads)'
      : 'graph-nav=inactive(rg/reads)';

  return `Tooling: ${stPart} · ${graphPart}`;
}

module.exports = {
  VALID_TOOLING_MODES,
  CREW_GRAPH_BINARY,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  PERSONA_GRAPH_OWNER,
  CREW_GRAPH_REL_PATH,
  LEGACY_PROPELLER_GRAPH_REL_PATH,
  LEGACY_RUSTY_GRAPH_REL_PATH,
  GRAPH_CANDIDATE_SPECS,
  normalizeToolingMode,
  tryNormalizeToolingMode,
  isValidOwnerId,
  validatePromptFilePath,
  getStandaloneConfigPath,
  readGraphOwner,
  readCrewRegistryTooling,
  readStandaloneToolingConfig,
  resolveInstallerToolingOptions,
  persistStandaloneToolingConfig,
  resolveWindowsPathExts,
  findExecutableOnPath,
  findCrewGraphExecutable,
  discoverLocalCodeGraph,
  parseCodeGraph,
  readLocalCodeGraph,
  resolveGraphOwnership,
  buildCrewGraphCommand,
  probeToolingEnvironment,
  resolveRuntimeToolingPolicy,
  loadLazyToolingPrompt,
  formatShellCommand,
  formatToolingContext,
};
