#!/usr/bin/env node
'use strict';

// Cross-platform (Windows, macOS, Linux) auto-discovery installer & updater for EdgeLord.
// Finds all installed local AI coding agent harnesses compatible with EdgeLord (Claude Code,
// Codex, GitHub Copilot CLI, Grok CLI, Antigravity CLI, Gemini CLI, Pi, Oh My Pi, OpenCode,
// Kilo Code, Cursor) and updates their plugins/caches/registries for seamless Singleton or
// Multi-Peer Ensemble coexistence.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { migrateCodexConfig } = require('./codex-config');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const {
  getHomeDir,
  resolveCrewConfigDir,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
  appendFileNoFollow,
  parsePlainJsonObject,
  copyTreeSafe,
} = require('../lib/fs-safe');
const {
  MAX_DESCRIPTOR_BYTES,
  validatePersonaDescriptor,
} = require('../hooks/ensemble');
const {
  normalizeToolingMode,
  resolveInstallerToolingOptions,
  persistStandaloneToolingConfig,
} = require('../hooks/tooling');
const {
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('./antigravity-mode');

const ROOT = path.resolve(__dirname, '..');
const REPO_SLUG = 'openasocket/EdgeLord';
const REPO_URL = 'https://github.com/openasocket/EdgeLord';
const REPO_GIT_URL = `${REPO_URL}.git`;
const MAX_CONFIG_BYTES = 1024 * 1024;
const CLAUDE_DEFAULT_IMPORT_LINE = '@~/.claude/CLAUDE.md';
const CLAUDE_BRIDGE_START = '<!-- crew-claude-bridge:start -->';
const CLAUDE_BRIDGE_END = '<!-- crew-claude-bridge:end -->';
const LEGACY_GRAPH_NAV_START = '<!-- crew-graph-nav:start -->';
const LEGACY_GRAPH_NAV_END = '<!-- crew-graph-nav:end -->';
const CLAUDE_PROFILE_MARKERS = Object.freeze(['settings.json', '.claude.json', 'plugins', 'projects']);

const ALLOWED_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);
const DEFAULT_WIN_PATHEXT = Object.freeze(['.exe', '.cmd', '.bat']);
const UNSAFE_WIN_CMD_CHAR_RE = /[\0\r\n"%&|<>^!]/;
const CONTROL_CHAR_RE = /[\0\r\n]/;

const EXCLUDED_SYNC_REL_PREFIXES = Object.freeze([
  '.crew/flashmob',
  '.github/workflows',
  'scripts/build-assets.py',
]);

const SUPPORTED_HARNESS_IDS = Object.freeze([
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
]);

const SUPPORTED_HARNESS_SET = new Set(SUPPORTED_HARNESS_IDS);

const HARNESS_DISPLAY_LABELS = Object.freeze({
  claude: 'Claude Code',
  codex: 'OpenAI Codex',
  copilot: 'GitHub Copilot CLI',
  grok: 'Grok CLI',
  antigravity: 'Antigravity CLI',
  gemini: 'Gemini CLI',
  pi: 'Pi / Oh My Pi',
  opencode: 'OpenCode / Kilo',
  cursor: 'Cursor',
});

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertPlainObjectField(obj, fieldName, label) {
  if (obj[fieldName] !== undefined && !isPlainObject(obj[fieldName])) {
    throw new Error(`Expected plain JSON object for ${fieldName} in ${label}`);
  }
}

function parseHarnessSelection(raw, flagName = '--harness') {
  if (typeof raw !== 'string') {
    throw new Error(`Invalid ${flagName}: expected one or more of ${SUPPORTED_HARNESS_IDS.join(', ')}`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Invalid ${flagName}: value cannot be empty (allowed: ${SUPPORTED_HARNESS_IDS.join(', ')})`);
  }
  const parsed = [];
  for (const part of trimmed.split(',')) {
    const id = part.trim().toLowerCase();
    if (!id) {
      throw new Error(`Invalid ${flagName}: empty harness entry in "${raw}" (allowed: ${SUPPORTED_HARNESS_IDS.join(', ')})`);
    }
    if (!SUPPORTED_HARNESS_SET.has(id)) {
      throw new Error(`Unknown harness "${part.trim()}" in ${flagName}; allowed: ${SUPPORTED_HARNESS_IDS.join(', ')}`);
    }
    if (!parsed.includes(id)) parsed.push(id);
  }
  return parsed;
}

function normalizeSelectedHarnesses(input, flagName = '--harness') {
  if (input === undefined || input === null) return null;
  if (typeof input === 'string') {
    return parseHarnessSelection(input, flagName);
  }
  const items = input instanceof Set ? Array.from(input) : Array.isArray(input) ? input : null;
  if (!items || items.length === 0) {
    throw new Error(`Invalid ${flagName}: expected one or more of ${SUPPORTED_HARNESS_IDS.join(', ')}`);
  }
  const normalized = [];
  for (const item of items) {
    for (const id of parseHarnessSelection(item, flagName)) {
      if (!normalized.includes(id)) normalized.push(id);
    }
  }
  return normalized;
}

function makeSkippedHarnessResult(id) {
  return {
    id,
    harness: HARNESS_DISPLAY_LABELS[id] || id,
    detected: false,
    skipped: true,
    action: 'skipped (not selected)',
  };
}

const SYNC_ITEMS = [
  'AGENTS.md',
  'README.md',
  'SPEC.md',
  'CREW_PROTOCOL.md',
  'LICENSE',
  'crew-persona.json',
  'package.json',
  'plugin.json',
  'gemini-extension.json',
  '.crew/sparks.example.yaml',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github/plugin',
  '.github/copilot-instructions.md',
  '.grok-plugin',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'lib',
  'scripts/install-all.js',
  'scripts/antigravity-mode.js',
  'scripts/codex-config.js',
  'scripts/cursor-sync.js',
  'assets',
];

function isExcludedSyncPath(srcRoot, candidatePath) {
  const rel = path.relative(srcRoot, candidatePath).split(path.sep).join('/');
  if (!rel || rel.startsWith('..')) return false;
  for (const prefix of EXCLUDED_SYNC_REL_PREFIXES) {
    if (rel === prefix || rel.startsWith(`${prefix}/`)) return true;
  }
  return false;
}

function readAndValidatePersonaManifest(rootDir = ROOT) {
  const manifestPath = path.join(rootDir, 'crew-persona.json');
  const rawText = readRegularFileBounded(manifestPath, MAX_DESCRIPTOR_BYTES, 'crew-persona.json', rootDir);
  if (Buffer.byteLength(rawText, 'utf8') <= 0) {
    throw new Error('crew-persona.json must not be empty');
  }
  const parsed = parsePlainJsonObject(rawText, 'crew-persona.json');
  const validated = validatePersonaDescriptor(parsed, { expectedId: 'edgelord', rawText });
  if (!validated) {
    throw new Error('crew-persona.json failed §4.5 schema or anti-hijack validation');
  }
  return {
    schemaVersion: 1,
    id: validated.id,
    handle: validated.handle,
    version: validated.version,
    kind: validated.kind,
    squad: validated.squad,
    pipelinePriority: validated.pipelinePriority,
    storeFile: validated.storeFile,
    wireEnvelope: validated.wireEnvelope,
    alterEgos: validated.alterEgos,
    themePosture: validated.themePosture,
    gates: validated.gates,
    pushbackDomain: validated.pushbackDomain,
    skills: validated.skills,
    memoryNamespace: validated.memoryNamespace,
    enclaveAware: validated.enclaveAware,
    installerScript: validated.installerScript,
  };
}

function registerPersonaPresence(opts = {}) {
  const env = opts.env || process.env;
  const dryRun = Boolean(opts.dryRun);
  const rootDir = opts.rootDir || ROOT;
  const manifest = readAndValidatePersonaManifest(rootDir);
  // Strip installerTargets and tooling before writing the drop-in descriptor so Rust
  // #[serde(deny_unknown_fields)] in registry_discovery.rs accepts it cleanly.
  const descriptor = { ...manifest };
  delete descriptor.installerTargets;
  delete descriptor.tooling;
  const crewDir = resolveCrewConfigDir(env);
  const registryDir = path.join(crewDir, 'registry');
  const personasDir = path.join(registryDir, 'personas');
  const targetFile = path.join(personasDir, `${descriptor.id}.json`);
  const presenceFile = path.join(registryDir, 'presence.jsonl');

  if (dryRun) {
    return {
      harness: 'Crew Presence Registry',
      detected: true,
      targetFile,
      presenceFile,
      action: `would register ${descriptor.id} -> ${targetFile}`,
    };
  }

  assertNoAncestorSymlinks(targetFile, 'persona descriptor', crewDir);
  assertNoAncestorSymlinks(presenceFile, 'presence.jsonl', crewDir);
  assertNotSymlinkIfExists(crewDir, 'CREW_CONFIG_DIR');
  assertNotSymlinkIfExists(registryDir, 'registry dir');
  assertNotSymlinkIfExists(personasDir, 'personas dir');
  assertNotSymlinkIfExists(targetFile, 'persona descriptor');
  assertNotSymlinkIfExists(presenceFile, 'presence.jsonl');

  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });

  const descriptorPayload = JSON.stringify(descriptor, null, 2) + '\n';
  if (Buffer.byteLength(descriptorPayload, 'utf8') > MAX_DESCRIPTOR_BYTES) {
    throw new Error(`Persona descriptor exceeds ${MAX_DESCRIPTOR_BYTES}-byte limit`);
  }
  writeAtomicNoFollow(targetFile, descriptorPayload, 'persona descriptor', 0o600, crewDir);

  const eventRecord = {
    tsIso: new Date().toISOString(),
    event: 'installed',
    id: descriptor.id,
    handle: descriptor.handle,
    version: descriptor.version,
    pipelinePriority: descriptor.pipelinePriority,
    storeFile: descriptor.storeFile,
  };
  const eventLine = JSON.stringify(eventRecord).replace(/[\r\n]/g, '') + '\n';
  if (Buffer.byteLength(eventLine, 'utf8') >= 4096) {
    throw new Error('Presence JSONL event exceeds 4096-byte limit');
  }
  appendFileNoFollow(presenceFile, eventLine, 'presence.jsonl', 0o600, crewDir);

  return {
    harness: 'Crew Presence Registry',
    detected: true,
    targetFile,
    presenceFile,
    action: `registered ${descriptor.id} -> ${targetFile}`,
  };
}

function readCurrentVersion(rootDir = ROOT) {
  try {
    const raw = readRegularFileBounded(path.join(rootDir, 'package.json'), MAX_CONFIG_BYTES, 'package.json', rootDir);
    const pkg = parsePlainJsonObject(raw, 'package.json');
    return typeof pkg.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '0.2.5';
  } catch {
    return '0.2.5';
  }
}

function resolveWindowsPathExts(pathext) {
  if (typeof pathext !== 'string' || !pathext.trim()) {
    return [...DEFAULT_WIN_PATHEXT];
  }
  const filtered = [];
  for (const part of pathext.split(';')) {
    const ext = part.trim().toLowerCase();
    if (!ext || !ALLOWED_WIN_PATHEXT.has(ext)) continue;
    if (!filtered.includes(ext)) filtered.push(ext);
  }
  return filtered.length > 0 ? filtered : [...DEFAULT_WIN_PATHEXT];
}

function isExistingRegularExecutable(filePath, platform = process.platform) {
  if (typeof filePath !== 'string' || !filePath.trim()) return false;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    if (platform !== 'win32') {
      fs.accessSync(filePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function findBinaryOnPath(binaryName, env = process.env, opts = {}) {
  const safeEnv = env || process.env;
  if (Object.prototype.hasOwnProperty.call(safeEnv, 'PATH') && safeEnv.PATH === '') {
    return null;
  }
  const platform = (opts && opts.platform) || process.platform;
  const isWin = platform === 'win32';
  const home = getHomeDir(safeEnv);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = (safeEnv.PATH || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [
        path.join(home, '.grok', 'bin'),
        path.join(home, 'AppData', 'Roaming', 'npm'),
        path.join(home, 'AppData', 'Local', 'Programs'),
      ]
    : [
        path.join(home, '.grok', 'bin'),
        path.join(home, '.local', 'bin'),
        '/opt/homebrew/bin',
        '/usr/local/bin',
      ];
  const searchDirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? resolveWindowsPathExts(safeEnv.PATHEXT) : [''];

  for (const dir of searchDirs) {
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

function validateWindowsCmdArg(value, label = 'argument') {
  if (typeof value !== 'string') {
    throw new Error(`Refusing unsafe Windows .cmd/.bat ${label}: expected string`);
  }
  if (UNSAFE_WIN_CMD_CHAR_RE.test(value) || value.endsWith('\\')) {
    throw new Error(`Refusing unsafe Windows .cmd/.bat ${label}`);
  }
  return value;
}

function buildWindowsCmdInvocation(binPath, args = [], env = process.env) {
  if (typeof binPath !== 'string' || !binPath.trim()) {
    throw new Error('Refusing unsafe Windows .cmd/.bat binary path: expected non-empty string');
  }
  validateWindowsCmdArg(binPath, 'binary path');
  if (!Array.isArray(args)) {
    throw new Error('Refusing unsafe Windows .cmd/.bat arguments: expected array');
  }
  for (const arg of args) {
    validateWindowsCmdArg(arg, 'argument');
  }
  const command = (env && env.ComSpec) || process.env.ComSpec || 'cmd.exe';
  const quotedLine = `"${[binPath, ...args].map((t) => `"${t}"`).join(' ')}"`;
  return {
    command,
    args: ['/d', '/s', '/c', quotedLine],
    options: {
      shell: false,
      windowsVerbatimArguments: true,
    },
  };
}

function runCliSafe(binPath, args, env = process.env, timeoutMs = 25000, opts = {}) {
  if (typeof binPath !== 'string' || !binPath || !Array.isArray(args)) {
    return { ok: false, status: -1, stdout: '', stderr: 'invalid command' };
  }

  const platform = (opts && opts.platform) || process.platform;
  const isWinCmd = platform === 'win32' && /\.(cmd|bat)$/i.test(binPath);
  let spawnCmd = binPath;
  let spawnArgs = args;
  let extraSpawnOpts = { shell: false };

  if (isWinCmd) {
    try {
      const inv = buildWindowsCmdInvocation(binPath, args, env);
      spawnCmd = inv.command;
      spawnArgs = inv.args;
      extraSpawnOpts = inv.options;
    } catch {
      return {
        ok: false,
        status: -1,
        stdout: '',
        stderr: 'Refusing unsafe Windows .cmd/.bat argument',
      };
    }
  }

  if (CONTROL_CHAR_RE.test(binPath)) {
    return { ok: false, status: -1, stdout: '', stderr: 'Refusing control characters in command path' };
  }
  for (const arg of args) {
    if (typeof arg !== 'string' || CONTROL_CHAR_RE.test(arg)) {
      return { ok: false, status: -1, stdout: '', stderr: 'Refusing unsafe control characters in argument' };
    }
  }

  const res = spawnSync(spawnCmd, spawnArgs, {
    cwd: (opts && opts.cwd) || ROOT,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    ...extraSpawnOpts,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function copyTreeFiltered(srcDir, destDir, stopDir = null) {
  const resolvedSrc = path.resolve(srcDir);
  const resolvedDest = path.resolve(destDir);
  assertNoAncestorSymlinks(resolvedDest, 'sync destination', stopDir);
  assertNoSymlinksInTree(resolvedDest, 'sync destination');
  fs.mkdirSync(resolvedDest, { recursive: true });

  const filter = (candidate) => !isExcludedSyncPath(resolvedSrc, candidate);

  for (const item of SYNC_ITEMS) {
    const srcPath = path.join(resolvedSrc, item);
    if (isExcludedSyncPath(resolvedSrc, srcPath)) continue;
    let srcStat;
    try {
      srcStat = fs.lstatSync(srcPath);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw err;
    }
    if (srcStat.isSymbolicLink()) {
      throw new Error(`Refusing symlink at sync source ${item}: ${srcPath}`);
    }
    const destPath = path.join(resolvedDest, item);
    copyTreeSafe(srcPath, destPath, `sync item ${item}`, stopDir || resolvedDest, {
      filter,
      srcStopDir: resolvedSrc,
    });
  }
}

function getLatestCommitSha() {
  const gitBin = findBinaryOnPath('git');
  if (!gitBin) return '';
  const res = runCliSafe(gitBin, ['rev-parse', 'HEAD'], process.env, 5000);
  return res.ok ? res.stdout.slice(0, 40) : '';
}

function maybeAutoPull(repoDir, gitBin, opts = {}) {
  const env = (opts && opts.env) || process.env;
  if (!gitBin) {
    return { attempted: false, pulled: false, skipped: true, reason: 'git binary not found' };
  }
  if (!repoDir || !fs.existsSync(path.join(repoDir, '.git'))) {
    return { attempted: false, pulled: false, skipped: true, reason: 'not a git repository' };
  }

  const runGit = (gitArgs, timeoutMs) =>
    runCliSafe(gitBin, ['-C', repoDir, ...gitArgs], env, timeoutMs, { cwd: repoDir });

  const branchRes = runGit(['symbolic-ref', '--quiet', '--short', 'HEAD'], 5000);
  if (!branchRes.ok || branchRes.stdout !== 'main') {
    const current = branchRes.ok && branchRes.stdout ? branchRes.stdout : 'detached HEAD';
    return {
      attempted: false,
      pulled: false,
      skipped: true,
      reason: `refusing auto-pull on non-main branch (${current})`,
    };
  }

  const remoteRes = runGit(['remote', 'get-url', 'origin'], 5000);
  if (!remoteRes.ok || !remoteRes.stdout) {
    return {
      attempted: false,
      pulled: false,
      skipped: true,
      reason: 'missing origin remote',
    };
  }

  const statusRes = runGit(['status', '--porcelain'], 5000);
  if (!statusRes.ok || statusRes.stdout !== '') {
    return {
      attempted: false,
      pulled: false,
      skipped: true,
      reason: 'working tree is not clean',
    };
  }

  const pullRes = runGit(['pull', '--ff-only', 'origin', 'main', '--tags'], 15000);
  if (pullRes.ok) {
    return {
      attempted: true,
      pulled: true,
      skipped: false,
      stdout: pullRes.stdout,
    };
  }

  return {
    attempted: true,
    pulled: false,
    skipped: false,
    status: pullRes.status,
    error: pullRes.stderr || pullRes.stdout || `git pull failed (exit ${pullRes.status})`,
  };
}

// --- Lexical TOML scanner for Grok [plugins].enabled ---

function parseTomlBasicString(text, startPos) {
  let pos = startPos + 1; // skip opening "
  let out = '';
  while (pos < text.length) {
    const ch = text[pos];
    if (ch === '"') {
      return { value: out, end: pos + 1 };
    }
    if (ch === '\n' || ch === '\r') {
      throw new Error('Unterminated basic string in [plugins].enabled');
    }
    if (ch === '\\') {
      pos += 1;
      if (pos >= text.length) {
        throw new Error('Unterminated escape sequence in [plugins].enabled');
      }
      const esc = text[pos];
      if (esc === '"') { out += '"'; pos += 1; }
      else if (esc === '\\') { out += '\\'; pos += 1; }
      else if (esc === 'n') { out += '\n'; pos += 1; }
      else if (esc === 'r') { out += '\r'; pos += 1; }
      else if (esc === 't') { out += '\t'; pos += 1; }
      else if (esc === 'b') { out += '\b'; pos += 1; }
      else if (esc === 'f') { out += '\f'; pos += 1; }
      else if (esc === 'u') {
        const hex = text.slice(pos + 1, pos + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new Error('Invalid \\u escape in [plugins].enabled');
        }
        out += String.fromCharCode(parseInt(hex, 16));
        pos += 5;
      } else if (esc === 'U') {
        const hex = text.slice(pos + 1, pos + 9);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) {
          throw new Error('Invalid \\U escape in [plugins].enabled');
        }
        out += String.fromCodePoint(parseInt(hex, 16));
        pos += 9;
      } else {
        throw new Error(`Invalid escape \\${esc} in [plugins].enabled`);
      }
      continue;
    }
    out += ch;
    pos += 1;
  }
  throw new Error('Unterminated basic string in [plugins].enabled');
}

function parseTomlLiteralString(text, startPos) {
  let pos = startPos + 1; // skip opening '
  let out = '';
  while (pos < text.length) {
    const ch = text[pos];
    if (ch === "'") {
      return { value: out, end: pos + 1 };
    }
    if (ch === '\n' || ch === '\r') {
      throw new Error('Unterminated literal string in [plugins].enabled');
    }
    out += ch;
    pos += 1;
  }
  throw new Error('Unterminated literal string in [plugins].enabled');
}

function consumeTomlLineEnd(text, pos) {
  while (pos < text.length && text[pos] !== '\n') pos += 1;
  if (pos < text.length && text[pos] === '\n') pos += 1;
  return pos;
}

function skipTomlSingleLineString(text, startPos, quoteChar) {
  let pos = startPos + 1;
  while (pos < text.length) {
    const ch = text[pos];
    if (ch === '\n' || ch === '\r') {
      throw new Error('Unterminated string in Grok config.toml');
    }
    if (quoteChar === '"' && ch === '\\') {
      pos += 1;
      if (pos >= text.length || text[pos] === '\n' || text[pos] === '\r') {
        throw new Error('Unterminated escape sequence in Grok config.toml');
      }
      pos += 1;
      continue;
    }
    if (ch === quoteChar) {
      return pos + 1;
    }
    pos += 1;
  }
  throw new Error('Unterminated string in Grok config.toml');
}

function skipTomlMultilineString(text, startPos, quoteChar) {
  let pos = startPos + 3;
  while (pos < text.length) {
    if (quoteChar === '"' && text[pos] === '\\') {
      if (pos + 1 >= text.length) {
        throw new Error('Unterminated escape in multiline string in Grok config.toml');
      }
      pos += 2;
      continue;
    }
    if (text[pos] === quoteChar) {
      let runEnd = pos;
      while (runEnd < text.length && text[runEnd] === quoteChar) runEnd += 1;
      const runLen = runEnd - pos;
      if (runLen >= 3) {
        if (runLen > 5) {
          throw new Error('Invalid multiline string delimiter in Grok config.toml');
        }
        return runEnd;
      }
      pos = runEnd;
      continue;
    }
    pos += 1;
  }
  throw new Error('Unterminated multiline string in Grok config.toml');
}

function assertTomlValueLineTail(text, pos, label = 'value') {
  while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) pos += 1;
  if (pos < text.length && text[pos] !== '\n' && text[pos] !== '\r' && text[pos] !== '#') {
    throw new Error(`Invalid trailing token after ${label} in Grok config.toml`);
  }
  return consumeTomlLineEnd(text, pos);
}

function consumeOpaqueTomlValue(text, startPos) {
  let pos = startPos;
  while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) pos += 1;
  if (pos >= text.length || text[pos] === '\n' || text[pos] === '\r' || text[pos] === '#') {
    throw new Error('Invalid TOML assignment in Grok config.toml: missing value');
  }

  const ch = text[pos];
  if (ch === '[' || ch === '{') {
    const stack = [];
    while (pos < text.length) {
      const c = text[pos];
      if (c === '#') {
        pos = consumeTomlLineEnd(text, pos);
        continue;
      }
      if (text.startsWith('"""', pos)) {
        pos = skipTomlMultilineString(text, pos, '"');
        continue;
      }
      if (text.startsWith("'''", pos)) {
        pos = skipTomlMultilineString(text, pos, "'");
        continue;
      }
      if (c === '"') {
        pos = skipTomlSingleLineString(text, pos, '"');
        continue;
      }
      if (c === "'") {
        pos = skipTomlSingleLineString(text, pos, "'");
        continue;
      }
      if (c === '[') {
        stack.push(']');
        pos += 1;
        continue;
      }
      if (c === '{') {
        stack.push('}');
        pos += 1;
        continue;
      }
      if (c === ']' || c === '}') {
        if (stack.length === 0 || stack[stack.length - 1] !== c) {
          throw new Error('Invalid TOML syntax in Grok config.toml: mismatched bracket or brace');
        }
        stack.pop();
        pos += 1;
        if (stack.length === 0) {
          return assertTomlValueLineTail(text, pos, 'array/table value');
        }
        continue;
      }
      pos += 1;
    }
    throw new Error('Unterminated array or inline table in Grok config.toml');
  }

  if (text.startsWith('"""', pos)) {
    pos = skipTomlMultilineString(text, pos, '"');
    return assertTomlValueLineTail(text, pos, 'multiline string');
  }
  if (text.startsWith("'''", pos)) {
    pos = skipTomlMultilineString(text, pos, "'");
    return assertTomlValueLineTail(text, pos, 'multiline string');
  }
  if (ch === '"') {
    pos = skipTomlSingleLineString(text, pos, '"');
    return assertTomlValueLineTail(text, pos, 'string');
  }
  if (ch === "'") {
    pos = skipTomlSingleLineString(text, pos, "'");
    return assertTomlValueLineTail(text, pos, 'string');
  }

  return consumeTomlLineEnd(text, pos);
}

function scanTomlKeySegment(line, startPos) {
  let pos = startPos;
  while (pos < line.length && (line[pos] === ' ' || line[pos] === '\t')) pos += 1;
  if (pos >= line.length) return null;

  const ch = line[pos];
  if (ch === '"') {
    if (line.startsWith('"""', pos)) return null;
    const parsed = parseTomlBasicString(line, pos);
    return { value: parsed.value, end: parsed.end };
  }
  if (ch === "'") {
    if (line.startsWith("'''", pos)) return null;
    const parsed = parseTomlLiteralString(line, pos);
    return { value: parsed.value, end: parsed.end };
  }
  if (/[A-Za-z0-9_-]/.test(ch)) {
    let end = pos + 1;
    while (end < line.length && /[A-Za-z0-9_-]/.test(line[end])) end += 1;
    return { value: line.slice(pos, end), end };
  }
  return null;
}

function scanTomlKeyAssignment(line) {
  const parts = [];
  let pos = 0;

  while (true) {
    const seg = scanTomlKeySegment(line, pos);
    if (!seg) return null;
    parts.push(seg.value);
    pos = seg.end;

    while (pos < line.length && (line[pos] === ' ' || line[pos] === '\t')) pos += 1;
    if (pos < line.length && line[pos] === '.') {
      pos += 1;
      continue;
    }
    break;
  }

  if (pos < line.length && line[pos] === '=') {
    return { parts, eqIndex: pos };
  }
  return null;
}

function parseTomlHeaderName(line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith('[')) return null;

  const isArrayTable = trimmed.startsWith('[[');
  let pos = isArrayTable ? 2 : 1;
  const parts = [];

  while (true) {
    const seg = scanTomlKeySegment(trimmed, pos);
    if (!seg) return null;
    parts.push(seg.value);
    pos = seg.end;

    while (pos < trimmed.length && (trimmed[pos] === ' ' || trimmed[pos] === '\t')) pos += 1;
    if (pos < trimmed.length && trimmed[pos] === '.') {
      pos += 1;
      continue;
    }
    break;
  }

  const closeDelim = isArrayTable ? ']]' : ']';
  if (!trimmed.startsWith(closeDelim, pos)) return null;
  pos += closeDelim.length;

  const rest = trimmed.slice(pos).trim();
  if (rest && !rest.startsWith('#')) return null;

  return { isArrayTable, parts };
}

function parseEnabledStringArray(text, valueStartPos) {
  let pos = valueStartPos;
  while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) pos += 1;

  if (pos >= text.length || text[pos] !== '[') {
    throw new Error('Invalid [plugins].enabled in Grok config.toml: expected an array');
  }
  pos += 1; // skip '['

  const items = [];
  let expectValueOrClose = true;
  let closed = false;

  while (pos < text.length) {
    const ch = text[pos];
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      pos += 1;
      continue;
    }
    if (ch === '#') {
      pos = consumeTomlLineEnd(text, pos);
      continue;
    }
    if (ch === ']') {
      pos += 1;
      closed = true;
      break;
    }
    if (!expectValueOrClose) {
      if (ch === ',') {
        pos += 1;
        expectValueOrClose = true;
        continue;
      }
      throw new Error('Invalid [plugins].enabled array in Grok config.toml: expected "," or "]"');
    }

    if (ch === '"') {
      if (text.startsWith('"""', pos)) {
        throw new Error('Invalid multiline string token in [plugins].enabled array in Grok config.toml');
      }
      const parsed = parseTomlBasicString(text, pos);
      items.push(parsed.value);
      pos = parsed.end;
      expectValueOrClose = false;
      continue;
    }
    if (ch === "'") {
      if (text.startsWith("'''", pos)) {
        throw new Error('Invalid multiline literal string token in [plugins].enabled array in Grok config.toml');
      }
      const parsed = parseTomlLiteralString(text, pos);
      items.push(parsed.value);
      pos = parsed.end;
      expectValueOrClose = false;
      continue;
    }

    throw new Error('Invalid token in [plugins].enabled array in Grok config.toml');
  }

  if (!closed) {
    throw new Error('Unterminated [plugins].enabled array in Grok config.toml');
  }

  while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) pos += 1;
  if (pos < text.length && text[pos] !== '\n' && text[pos] !== '#') {
    throw new Error('Invalid trailing token after [plugins].enabled array in Grok config.toml');
  }

  const endPos = consumeTomlLineEnd(text, pos);
  return { items, end: endPos };
}

function parseOrphanedEnabledLine(trimmedLine) {
  if (/^\]\s*(?:#.*)?$/.test(trimmedLine)) {
    return { items: [], closesOrphan: true };
  }
  const items = [];
  let pos = 0;
  let sawItem = false;
  while (pos < trimmedLine.length) {
    while (pos < trimmedLine.length && (trimmedLine[pos] === ' ' || trimmedLine[pos] === '\t')) pos += 1;
    if (pos >= trimmedLine.length || trimmedLine[pos] === '#') break;
    const ch = trimmedLine[pos];
    if (ch === '"') {
      const parsed = parseTomlBasicString(trimmedLine, pos);
      items.push(parsed.value);
      pos = parsed.end;
      sawItem = true;
    } else if (ch === "'") {
      const parsed = parseTomlLiteralString(trimmedLine, pos);
      items.push(parsed.value);
      pos = parsed.end;
      sawItem = true;
    } else {
      return null;
    }
    while (pos < trimmedLine.length && (trimmedLine[pos] === ' ' || trimmedLine[pos] === '\t')) pos += 1;
    if (pos < trimmedLine.length && trimmedLine[pos] === ',') {
      pos += 1;
      continue;
    }
    if (pos < trimmedLine.length && trimmedLine[pos] === '#') break;
    if (pos < trimmedLine.length) return null;
  }
  return sawItem ? { items, closesOrphan: false } : null;
}

/**
 * Safely merges a plugin ID into the `[plugins]` section's `enabled = [...]` array in Grok's config.toml.
 * Uses a lexical TOML scanner that supports single-line & multiline arrays with comments and quotes,
 * preserves sibling multiline arrays untouched, and fails closed on malformed/non-array/unterminated enabled values.
 */
function mergeGrokEnabledPluginsToml(tomlContent, pluginId = 'edgelord') {
  const safePluginId = String(pluginId || '').trim();
  if (!/^[a-z0-9-]+$/.test(safePluginId)) {
    throw new Error(`Invalid Grok plugin ID "${pluginId}": must match ^[a-z0-9-]+$`);
  }
  const text = String(tomlContent || '').replace(/\r\n/g, '\n');

  const collected = new Set();
  const segments = []; // { type: 'keep' | 'first-enabled' | 'drop' | 'insert-here', text?: string }
  let foundPluginsHeader = false;
  let inPlugins = false;
  let sawEnabledInPlugins = false;
  let afterEnabledInPlugins = false;
  let insertedPlaceholder = false;

  let pos = 0;
  while (pos < text.length) {
    const stmtStart = pos;
    let lineEnd = text.indexOf('\n', pos);
    const nextLineStart = lineEnd === -1 ? text.length : lineEnd + 1;
    const rawLine = text.slice(stmtStart, lineEnd === -1 ? text.length : lineEnd);
    const trimmed = rawLine.trim();

    if (!trimmed || trimmed.startsWith('#')) {
      segments.push({ type: 'keep', text: text.slice(stmtStart, nextLineStart) });
      pos = nextLineStart;
      continue;
    }

    if (trimmed.startsWith('[')) {
      const header = parseTomlHeaderName(rawLine);
      if (!header) {
        throw new Error(`Invalid TOML table header in Grok config.toml: ${trimmed.slice(0, 80)}`);
      }
      if (inPlugins && !sawEnabledInPlugins && !insertedPlaceholder) {
        segments.push({ type: 'insert-here' });
        insertedPlaceholder = true;
      }
      inPlugins = !header.isArrayTable && header.parts.length === 1 && header.parts[0] === 'plugins';
      if (inPlugins) foundPluginsHeader = true;
      afterEnabledInPlugins = false;
      segments.push({ type: 'keep', text: text.slice(stmtStart, nextLineStart) });
      pos = nextLineStart;
      continue;
    }

    const assignment = scanTomlKeyAssignment(rawLine);
    if (assignment) {
      const valueStartAbs = stmtStart + assignment.eqIndex + 1;
      const isEnabledKey =
        inPlugins && assignment.parts.length === 1 && assignment.parts[0] === 'enabled';

      if (isEnabledKey) {
        const parsed = parseEnabledStringArray(text, valueStartAbs);
        for (const item of parsed.items) {
          const clean = String(item).trim();
          if (clean) collected.add(clean);
        }
        if (!sawEnabledInPlugins) {
          segments.push({ type: 'first-enabled' });
          sawEnabledInPlugins = true;
          insertedPlaceholder = true;
        } else {
          segments.push({ type: 'drop' });
        }
        afterEnabledInPlugins = true;
        pos = parsed.end;
        continue;
      }

      // Sibling / dotted / non-[plugins] assignment — consume full value and preserve verbatim
      afterEnabledInPlugins = false;
      const stmtEnd = consumeOpaqueTomlValue(text, valueStartAbs);
      segments.push({ type: 'keep', text: text.slice(stmtStart, stmtEnd) });
      pos = stmtEnd;
      continue;
    }

    // Legacy self-healing: orphaned multi-line array remnants immediately following a closed enabled = [...]
    if (inPlugins && afterEnabledInPlugins) {
      let orphan = null;
      try {
        orphan = parseOrphanedEnabledLine(trimmed);
      } catch {
        orphan = null;
      }
      if (orphan) {
        for (const item of orphan.items) {
          const clean = String(item).trim();
          if (clean) collected.add(clean);
        }
        segments.push({ type: 'drop' });
        if (orphan.closesOrphan) afterEnabledInPlugins = false;
        pos = nextLineStart;
        continue;
      }
    }

    throw new Error(`Invalid TOML syntax in Grok config.toml: ${trimmed.slice(0, 80)}`);
  }

  if (!foundPluginsHeader) {
    const trimmedEnd = text.trimEnd();
    return (trimmedEnd ? `${trimmedEnd}\n\n` : '') + `[plugins]\nenabled = [${JSON.stringify(safePluginId)}]\n`;
  }

  if (inPlugins && !sawEnabledInPlugins && !insertedPlaceholder) {
    segments.push({ type: 'insert-here' });
    insertedPlaceholder = true;
  }

  collected.add(safePluginId);
  const formattedArray = `enabled = [${[...collected].map((p) => JSON.stringify(p)).join(', ')}]\n`;

  let out = '';
  for (const seg of segments) {
    if (seg.type === 'keep') {
      out += seg.text;
    } else if (seg.type === 'first-enabled') {
      out += formattedArray;
    } else if (seg.type === 'insert-here') {
      if (out.length > 0 && !out.endsWith('\n')) out += '\n';
      out += formattedArray;
    }
  }

  return out.replace(/(?<!\n)\n+$/, '\n');
}

// --- Standalone skill mirroring / pruning (Claude, Codex, Grok) ---

function listOwnSkillNames(rootDir = ROOT) {
  const skillsDir = path.join(rootDir, 'skills');
  const st = assertNotSymlinkIfExists(skillsDir, 'source skills dir');
  if (!st || !st.isDirectory()) return [];
  const names = [];
  for (const ent of fs.readdirSync(skillsDir, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const skillMd = path.join(skillsDir, ent.name, 'SKILL.md');
    if (fs.existsSync(skillMd)) {
      names.push(ent.name);
    }
  }
  return names.sort();
}

function syncHarnessStandaloneSkills(harnessRoot, opts = {}) {
  const ownSkills = listOwnSkillNames(ROOT);
  if (ownSkills.length === 0) return { mirrored: [], pruned: [] };
  const skillsRoot = path.join(harnessRoot, 'skills');

  if (opts.mirrorSkills === true) {
    assertNoAncestorSymlinks(skillsRoot, 'harness skills dir', harnessRoot);
    fs.mkdirSync(skillsRoot, { recursive: true });
    for (const skillName of ownSkills) {
      const srcSkill = path.join(ROOT, 'skills', skillName);
      const destSkill = path.join(skillsRoot, skillName);
      copyTreeSafe(srcSkill, destSkill, `mirrored skill ${skillName}`, harnessRoot);
    }
    return { mirrored: ownSkills, pruned: [] };
  }

  // Default (mirrorSkills = false): prune only stale EdgeLord standalone skill directories
  let rootStat;
  try {
    rootStat = fs.lstatSync(skillsRoot);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { mirrored: [], pruned: [] };
    throw err;
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return { mirrored: [], pruned: [] };
  }

  const pruned = [];
  for (const skillName of ownSkills) {
    const target = path.join(skillsRoot, skillName);
    let st;
    try {
      st = fs.lstatSync(target);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw err;
    }
    if (st.isSymbolicLink() || !st.isDirectory()) continue;
    fs.rmSync(target, { recursive: true, force: true });
    pruned.push(skillName);
  }
  return { mirrored: [], pruned };
}

function lstatExists(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    throw err;
  }
}

function resolveEnvDirOverride(env, key, fallbackPath) {
  const raw = env && typeof env[key] === 'string' ? env[key].trim() : '';
  return raw ? path.resolve(raw) : fallbackPath;
}

function resolveStopDir(targetRoot, home) {
  const resolvedHome = path.resolve(home);
  const resolvedTarget = path.resolve(targetRoot);
  const insideHome =
    resolvedTarget === resolvedHome || resolvedTarget.startsWith(`${resolvedHome}${path.sep}`);
  return insideHome ? resolvedHome : null;
}

function isClaudeProfileDirectory(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    for (const marker of CLAUDE_PROFILE_MARKERS) {
      if (lstatExists(path.join(dirPath, marker))) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function discoverClaudeConfigRoots(home, env, binPath) {
  const explicit = env && typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim()
    ? env.CLAUDE_CONFIG_DIR.trim()
    : '';
  if (explicit) {
    const root = resolveEnvDirOverride(env, 'CLAUDE_CONFIG_DIR', path.join(home, '.claude'));
    return lstatExists(root) || binPath ? [root] : [];
  }

  const roots = [];
  const defaultRoot = path.join(home, '.claude');
  if (lstatExists(defaultRoot) || binPath) {
    roots.push(defaultRoot);
  }

  try {
    const homeSt = fs.lstatSync(home);
    if (!homeSt.isSymbolicLink() && homeSt.isDirectory()) {
      const entries = fs.readdirSync(home).sort();
      for (const name of entries) {
        if (!/^\.claude-[A-Za-z0-9._-]+$/.test(name)) continue;
        const candidate = path.join(home, name);
        if (isClaudeProfileDirectory(candidate)) {
          roots.push(candidate);
        }
      }
    }
  } catch {
    // Ignore unreadable home directory
  }

  return roots;
}

function hasClaudeDefaultImport(text, defaultClaudeRoot = null) {
  const src = String(text || '');
  const resolvedDefaultMd =
    typeof defaultClaudeRoot === 'string' && defaultClaudeRoot.trim()
      ? path.join(path.resolve(defaultClaudeRoot.trim()), 'CLAUDE.md')
      : '';
  for (const rawLine of src.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('@')) continue;
    const ref = line.slice(1).trim();
    if (
      ref === '~/.claude/CLAUDE.md' ||
      ref === '$HOME/.claude/CLAUDE.md' ||
      (resolvedDefaultMd && ref === resolvedDefaultMd)
    ) {
      return true;
    }
  }
  return false;
}

function stripMarkedBlocksLinear(text, startMarker, endMarker) {
  const src = String(text || '');
  let out = '';
  let pos = 0;
  while (pos < src.length) {
    const startIdx = src.indexOf(startMarker, pos);
    if (startIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const endIdx = src.indexOf(endMarker, startIdx + startMarker.length);
    if (endIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const sliceEnd = startIdx > pos && src[startIdx - 1] === '\n' ? startIdx - 1 : startIdx;
    out += src.slice(pos, sliceEnd);
    out += '\n';
    let nextPos = endIdx + endMarker.length;
    if (nextPos < src.length && src[nextPos] === '\n') {
      nextPos += 1;
    }
    pos = nextPos;
  }
  return out;
}

/**
 * Ensures Claude Code 2.1.356+ secondary profiles (`claudeRoot !== ~/.claude`)
 * inherit `~/.claude/CLAUDE.md` via `@~/.claude/CLAUDE.md` (opt-out via
 * `CREW_CLAUDE_NO_IMPORT=1`) and strips duplicate managed Crew blocks when
 * `~/.claude/CLAUDE.md` already supplies them, preventing double token burn.
 * Primary `~/.claude/CLAUDE.md` is never created or bloated by EdgeLord.
 */
function syncSecondaryClaudeMdHygiene(claudeRoot, home, stopDir = null, opts = {}) {
  const resolvedRoot = path.resolve(claudeRoot);
  const defaultRoot = path.resolve(path.join(home, '.claude'));
  const claudeMdPath = path.join(resolvedRoot, 'CLAUDE.md');

  assertNoAncestorSymlinks(claudeMdPath, 'Claude CLAUDE.md', stopDir);
  const existingStat = assertNotSymlinkIfExists(claudeMdPath, 'Claude CLAUDE.md');
  if (existingStat && !existingStat.isFile()) {
    throw new Error(`Invalid Claude CLAUDE.md: must be a regular file (${claudeMdPath})`);
  }

  if (resolvedRoot === defaultRoot) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: false,
      deduplicatedBlocks: false,
      path: claudeMdPath,
    };
  }

  const safeEnv = (opts && opts.env) || process.env;
  const noDefaultImport =
    Boolean(opts && opts.noDefaultImport === true) ||
    String((safeEnv && safeEnv.CREW_CLAUDE_NO_IMPORT) || '').trim() === '1';

  let defaultClaudeMdExists = false;
  let defaultHasCrewBridge = false;
  let defaultHasGraphNav = false;
  try {
    const defMdPath = path.join(defaultRoot, 'CLAUDE.md');
    const defStopDir = path.resolve(home);
    assertNoAncestorSymlinks(defMdPath, 'Default Claude CLAUDE.md', defStopDir);
    const defSt = assertNotSymlinkIfExists(defMdPath, 'Default Claude CLAUDE.md');
    if (defSt && defSt.isFile() && defSt.size > 0 && defSt.size <= MAX_CONFIG_BYTES) {
      const defText = readRegularFileBounded(defMdPath, MAX_CONFIG_BYTES, 'Default Claude CLAUDE.md', defStopDir);
      defaultClaudeMdExists = Boolean(defText.trim());
      defaultHasCrewBridge = defText.includes(CLAUDE_BRIDGE_START) && defText.includes(CLAUDE_BRIDGE_END);
      defaultHasGraphNav = defText.includes(LEGACY_GRAPH_NAV_START) && defText.includes(LEGACY_GRAPH_NAV_END);
    }
  } catch {
    defaultClaudeMdExists = false;
    defaultHasCrewBridge = false;
    defaultHasGraphNav = false;
  }

  const existing = existingStat
    ? readRegularFileBounded(claudeMdPath, MAX_CONFIG_BYTES, 'Claude CLAUDE.md', stopDir)
    : '';

  if (!defaultClaudeMdExists || noDefaultImport) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: hasClaudeDefaultImport(existing, defaultRoot),
      deduplicatedBlocks: false,
      path: claudeMdPath,
    };
  }

  let bodyText = existing;
  let deduplicatedBlocks = false;
  if (defaultHasCrewBridge && bodyText.includes(CLAUDE_BRIDGE_START) && bodyText.includes(CLAUDE_BRIDGE_END)) {
    const stripped = stripMarkedBlocksLinear(bodyText, CLAUDE_BRIDGE_START, CLAUDE_BRIDGE_END);
    if (stripped !== bodyText) {
      bodyText = stripped;
      deduplicatedBlocks = true;
    }
  }
  if (defaultHasGraphNav && bodyText.includes(LEGACY_GRAPH_NAV_START) && bodyText.includes(LEGACY_GRAPH_NAV_END)) {
    const stripped = stripMarkedBlocksLinear(bodyText, LEGACY_GRAPH_NAV_START, LEGACY_GRAPH_NAV_END);
    if (stripped !== bodyText) {
      bodyText = stripped;
      deduplicatedBlocks = true;
    }
  }

  bodyText = bodyText.replace(/\n{3,}/g, '\n\n').trim();
  if (!hasClaudeDefaultImport(bodyText, defaultRoot)) {
    bodyText = bodyText
      ? `${CLAUDE_DEFAULT_IMPORT_LINE}\n\n${bodyText}`
      : CLAUDE_DEFAULT_IMPORT_LINE;
  }

  const next = `${bodyText}\n`;
  if (next === existing) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: true,
      deduplicatedBlocks: false,
      path: claudeMdPath,
    };
  }

  writeAtomicNoFollow(claudeMdPath, next, 'Claude CLAUDE.md', 0o600, stopDir);
  return {
    changed: true,
    inheritedDefaultClaudeMd: true,
    deduplicatedBlocks,
    path: claudeMdPath,
  };
}

// --- Per-harness sync functions ---

function syncSingleClaudeConfigRoot(claudeRoot, binPath, home, version, commitSha, opts, explicitClaudeConfigDir = false) {
  const resolvedRoot = path.resolve(claudeRoot);
  const defaultRoot = path.resolve(path.join(home, '.claude'));
  const stopDir = resolveStopDir(resolvedRoot, home);
  const noHooks = Boolean(opts && opts.noHooks);

  assertNoAncestorSymlinks(resolvedRoot, 'Claude config dir', stopDir);
  const rootStat = assertNotSymlinkIfExists(resolvedRoot, 'Claude config dir');
  if (rootStat && !rootStat.isDirectory()) {
    throw new Error(`Invalid Claude config dir: must be a directory (${resolvedRoot})`);
  }

  const pluginsRoot = path.join(resolvedRoot, 'plugins');
  assertNoAncestorSymlinks(pluginsRoot, 'Claude plugins dir', stopDir);
  const pluginsStat = assertNotSymlinkIfExists(pluginsRoot, 'Claude plugins dir');
  if (pluginsStat && !pluginsStat.isDirectory()) {
    throw new Error(`Invalid Claude plugins dir: must be a directory (${pluginsRoot})`);
  }

  const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
  const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
  const settingsFile = path.join(resolvedRoot, 'settings.json');
  const claudeMdFile = path.join(resolvedRoot, 'CLAUDE.md');

  // Step 1: Validate all existing JSON configs & CLAUDE.md symlink safety BEFORE mutating disk.
  assertNoAncestorSymlinks(claudeMdFile, 'Claude CLAUDE.md', stopDir);
  const mdPreStat = assertNotSymlinkIfExists(claudeMdFile, 'Claude CLAUDE.md');
  if (mdPreStat && !mdPreStat.isFile()) {
    throw new Error(`Invalid Claude CLAUDE.md: must be a regular file (${claudeMdFile})`);
  }

  const rawKnownMp = readRegularFileBoundedIfExists(knownMpFile, MAX_CONFIG_BYTES, 'Claude known_marketplaces.json', stopDir);
  const known = rawKnownMp !== null ? parsePlainJsonObject(rawKnownMp, 'Claude known_marketplaces.json') : {};

  const rawInstalled = readRegularFileBoundedIfExists(installedFile, MAX_CONFIG_BYTES, 'Claude installed_plugins.json', stopDir);
  const data = rawInstalled !== null ? parsePlainJsonObject(rawInstalled, 'Claude installed_plugins.json') : { version: 2, plugins: {} };
  assertPlainObjectField(data, 'plugins', 'Claude installed_plugins.json');

  const rawSettings = readRegularFileBoundedIfExists(settingsFile, MAX_CONFIG_BYTES, 'Claude settings.json', stopDir);
  const s = rawSettings !== null ? parsePlainJsonObject(rawSettings, 'Claude settings.json') : {};
  assertPlainObjectField(s, 'enabledPlugins', 'Claude settings.json');
  assertPlainObjectField(s, 'extraKnownMarketplaces', 'Claude settings.json');

  const actions = [];
  if (binPath && !noHooks) {
    const profileEnv =
      resolvedRoot === defaultRoot && !explicitClaudeConfigDir
        ? opts.env
        : { ...opts.env, CLAUDE_CONFIG_DIR: resolvedRoot };
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], profileEnv);
    runCliSafe(binPath, ['plugin', 'marketplace', 'update', 'edgelord'], profileEnv);
    const up = runCliSafe(binPath, ['plugin', 'update', 'edgelord@edgelord'], profileEnv);
    if (!up.ok) {
      runCliSafe(binPath, ['plugin', 'install', 'edgelord@edgelord'], profileEnv);
    }
    actions.push('CLI updated');
  }

  fs.mkdirSync(pluginsRoot, { recursive: true });

  const nowIso = new Date().toISOString();
  const mpDir = path.join(pluginsRoot, 'marketplaces', 'edgelord');
  copyTreeFiltered(ROOT, mpDir, resolvedRoot);

  const cacheParent = path.join(pluginsRoot, 'cache', 'edgelord', 'edgelord');
  const targetCacheDir = path.join(cacheParent, version);
  copyTreeFiltered(ROOT, targetCacheDir, resolvedRoot);
  const cacheParentStat = assertNotSymlinkIfExists(cacheParent, 'Claude cache parent');
  if (cacheParentStat && cacheParentStat.isDirectory()) {
    for (const sub of fs.readdirSync(cacheParent)) {
      const subPath = path.join(cacheParent, sub);
      const subStat = assertNotSymlinkIfExists(subPath, `Claude cache version ${sub}`);
      if (sub !== version && subStat && subStat.isDirectory()) {
        copyTreeFiltered(ROOT, subPath, resolvedRoot);
      }
    }
  }

  known.edgelord = {
    source: { source: 'github', repo: REPO_SLUG },
    installLocation: mpDir,
    lastUpdated: nowIso,
  };
  writeAtomicNoFollow(knownMpFile, JSON.stringify(known, null, 2) + '\n', 'Claude known_marketplaces.json', 0o600, stopDir);

  data.plugins = data.plugins || {};
  const prevEntry = Array.isArray(data.plugins['edgelord@edgelord']) && data.plugins['edgelord@edgelord'][0];
  data.plugins['edgelord@edgelord'] = [
    {
      scope: (prevEntry && prevEntry.scope) || 'user',
      installPath: targetCacheDir,
      version,
      installedAt: (prevEntry && prevEntry.installedAt) || nowIso,
      lastUpdated: nowIso,
      ...(commitSha ? { gitCommitSha: commitSha } : {}),
    },
  ];
  writeAtomicNoFollow(installedFile, JSON.stringify(data, null, 2) + '\n', 'Claude installed_plugins.json', 0o600, stopDir);

  s.enabledPlugins = s.enabledPlugins || {};
  s.enabledPlugins['edgelord@edgelord'] = noHooks ? false : true;
  s.extraKnownMarketplaces = s.extraKnownMarketplaces || {};
  s.extraKnownMarketplaces.edgelord = {
    source: { source: 'github', repo: REPO_SLUG },
  };
  writeAtomicNoFollow(settingsFile, JSON.stringify(s, null, 2) + '\n', 'Claude settings.json', 0o600, stopDir);

  const mdSync = syncSecondaryClaudeMdHygiene(resolvedRoot, home, stopDir, opts);
  const skillSync = syncHarnessStandaloneSkills(resolvedRoot, opts);

  actions.push(`cache & marketplace synced -> v${version}${noHooks ? ' (managed --no-hooks)' : ''}`);
  if (mdSync.deduplicatedBlocks) actions.push('deduplicated CLAUDE.md');
  if (skillSync.mirrored.length > 0) actions.push(`mirrored ${skillSync.mirrored.length} skills`);
  if (skillSync.pruned.length > 0) actions.push(`pruned ${skillSync.pruned.length} duplicate skills`);

  return {
    claudeRoot: resolvedRoot,
    action: actions.join(' · '),
    mdSync,
    skillSync,
  };
}

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const explicitClaudeConfigDir = Boolean(
    opts && opts.env && typeof opts.env.CLAUDE_CONFIG_DIR === 'string' && opts.env.CLAUDE_CONFIG_DIR.trim()
  );
  const roots = discoverClaudeConfigRoots(home, opts.env, binPath);
  if (roots.length === 0) {
    return { id: 'claude', harness: HARNESS_DISPLAY_LABELS.claude, detected: false, action: 'skipped (not installed)' };
  }
  const profileNames = roots.map((r) => path.basename(r));
  const profileSuffix = roots.length > 1 ? ` across ${roots.length} profiles (${profileNames.join(', ')})` : '';
  if (opts.dryRun) {
    return {
      id: 'claude',
      harness: HARNESS_DISPLAY_LABELS.claude,
      detected: true,
      binary: binPath || roots[0],
      profiles: profileNames,
      action: `would update to v${version}${profileSuffix}`,
    };
  }

  let primaryAction = `cache & marketplace synced -> v${version}`;
  for (let i = 0; i < roots.length; i += 1) {
    const synced = syncSingleClaudeConfigRoot(roots[i], binPath, home, version, commitSha, opts, explicitClaudeConfigDir);
    if (i === 0) primaryAction = synced.action;
  }

  return {
    id: 'claude',
    harness: HARNESS_DISPLAY_LABELS.claude,
    detected: true,
    binary: binPath || roots[0],
    profiles: profileNames,
    action: `${primaryAction}${profileSuffix}`,
  };
}

function syncCodex(binPath, home, version, opts) {
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  const rootStat = assertNotSymlinkIfExists(codexRoot, 'Codex config dir');
  const hasDir = Boolean(rootStat);
  if (!binPath && !hasDir) {
    return { id: 'codex', harness: HARNESS_DISPLAY_LABELS.codex, detected: false, action: 'skipped (not installed)' };
  }
  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });
  if (opts.dryRun) {
    return { id: 'codex', harness: HARNESS_DISPLAY_LABELS.codex, detected: true, binary: binPath || codexRoot, action: `would update to v${version}` };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'add', 'edgelord@edgelord'], opts.env);
  }

  assertNoAncestorSymlinks(codexRoot, 'Codex config dir', home);
  fs.mkdirSync(codexRoot, { recursive: true });

  const cacheParent = path.join(codexRoot, 'plugins', 'cache', 'edgelord', 'edgelord');
  const targetCacheDir = path.join(cacheParent, version);
  copyTreeFiltered(ROOT, targetCacheDir, codexRoot);
  const cacheParentStat = assertNotSymlinkIfExists(cacheParent, 'Codex cache parent');
  if (cacheParentStat && cacheParentStat.isDirectory()) {
    for (const sub of fs.readdirSync(cacheParent)) {
      const subPath = path.join(cacheParent, sub);
      const subStat = assertNotSymlinkIfExists(subPath, `Codex cache version ${sub}`);
      if (sub !== version && subStat && subStat.isDirectory()) {
        copyTreeFiltered(ROOT, subPath, codexRoot);
      }
    }
  }

  const configToml = path.join(codexRoot, 'config.toml');
  const rawToml = readRegularFileBoundedIfExists(configToml, MAX_CONFIG_BYTES, 'Codex config.toml', codexRoot);
  let toml = rawToml !== null ? rawToml : '';
  let changed = rawToml === null;
  if (!toml.includes('[marketplaces.edgelord]')) {
    toml = (toml.trimEnd() ? toml.trimEnd() + '\n\n' : '') + `[marketplaces.edgelord]\nsource_type = "git"\nsource = "${REPO_GIT_URL}"\n`;
    changed = true;
  }
  if (!toml.includes('[plugins."edgelord@edgelord"]')) {
    toml = (toml.trimEnd() ? toml.trimEnd() + '\n\n' : '') + '[plugins."edgelord@edgelord"]\nenabled = true\n';
    changed = true;
  } else {
    const updated = toml.replace(
      /(\[plugins\."edgelord@edgelord"\]\s*\n\s*enabled\s*=\s*)false/g,
      '$1true'
    );
    if (updated !== toml) {
      toml = updated;
      changed = true;
    }
  }
  if (changed) {
    writeAtomicNoFollow(configToml, toml, 'Codex config.toml', 0o600, codexRoot);
  }

  const skillSync = syncHarnessStandaloneSkills(codexRoot, opts);
  actions.push(`cache & config synced -> v${version}`);
  if (skillSync.mirrored.length > 0) actions.push(`mirrored ${skillSync.mirrored.length} skills`);
  if (skillSync.pruned.length > 0) actions.push(`pruned ${skillSync.pruned.length} duplicate skills`);

  return {
    id: 'codex',
    harness: HARNESS_DISPLAY_LABELS.codex,
    detected: true,
    binary: binPath || codexRoot,
    action: actions.join(' · ') || `updated to v${version}`,
  };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const rootStat = assertNotSymlinkIfExists(grokRoot, 'Grok config dir');
  const hasDir = Boolean(rootStat);
  if (!binPath && !hasDir) {
    return { id: 'grok', harness: HARNESS_DISPLAY_LABELS.grok, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'grok', harness: HARNESS_DISPLAY_LABELS.grok, detected: true, binary: binPath || grokRoot, action: `would update to v${version}` };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.env);
  }

  assertNoAncestorSymlinks(grokRoot, 'Grok config dir', home);
  const nowIso = new Date().toISOString();
  const installedDir = path.join(grokRoot, 'installed-plugins');
  assertNoAncestorSymlinks(installedDir, 'Grok installed-plugins dir', home);
  fs.mkdirSync(installedDir, { recursive: true });

  const entries = fs.readdirSync(installedDir).filter((e) => e === 'edgelord' || e.startsWith('edgelord-'));
  const targetFolder = entries[0] || 'edgelord-local';
  const targetPath = path.join(installedDir, targetFolder);
  assertNotSymlinkIfExists(targetPath, 'Grok plugin dir');
  copyTreeFiltered(ROOT, targetPath, grokRoot);

  const regFile = path.join(installedDir, 'registry.json');
  const rawReg = readRegularFileBoundedIfExists(regFile, MAX_CONFIG_BYTES, 'Grok registry.json', grokRoot);
  const reg = rawReg !== null ? parsePlainJsonObject(rawReg, 'Grok registry.json') : { version: 1, repos: {} };
  assertPlainObjectField(reg, 'repos', 'Grok registry.json');
  reg.version = reg.version || 1;
  reg.repos = reg.repos || {};
  const existing = reg.repos[targetFolder];
  reg.repos[targetFolder] = {
    kind: {
      type: 'Git',
      url: REPO_URL,
      commit: commitSha || (existing && existing.kind && existing.kind.commit) || 'HEAD',
    },
    installed_at: (existing && existing.installed_at) || nowIso,
    updated_at: nowIso,
    path: targetPath,
    plugins: { edgelord: {} },
  };
  writeAtomicNoFollow(regFile, JSON.stringify(reg, null, 2) + '\n', 'Grok registry.json', 0o600, grokRoot);
  actions.push(`synced ${targetFolder} -> v${version}`);

  const cfgFile = path.join(grokRoot, 'config.toml');
  const rawCfg = readRegularFileBoundedIfExists(cfgFile, MAX_CONFIG_BYTES, 'Grok config.toml', grokRoot);
  let tomlError = null;
  try {
    const merged = mergeGrokEnabledPluginsToml(rawCfg || '', 'edgelord');
    if (rawCfg === null || merged !== rawCfg) {
      writeAtomicNoFollow(cfgFile, merged, 'Grok config.toml', 0o600, grokRoot);
      actions.push('enabled in config.toml');
    }
  } catch (err) {
    tomlError = err && err.message ? err.message : String(err);
    actions.push(`warning: config.toml not updated (${tomlError})`);
  }

  const skillSync = syncHarnessStandaloneSkills(grokRoot, opts);
  if (skillSync.mirrored.length > 0) actions.push(`mirrored ${skillSync.mirrored.length} skills`);
  if (skillSync.pruned.length > 0) actions.push(`pruned ${skillSync.pruned.length} duplicate skills`);

  const result = {
    id: 'grok',
    harness: HARNESS_DISPLAY_LABELS.grok,
    detected: true,
    binary: binPath || grokRoot,
    action: actions.join(' · ') || `updated to v${version}`,
  };
  if (tomlError) result.error = tomlError;
  return result;
}

function syncAntigravity(binPath, home, version, opts = {}) {
  const pluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const agyPluginDir = path.join(pluginsRoot, 'edgelord');
  const antigravityMode = resolveAntigravityMode(opts, opts.env);
  const pluginsRootStat = assertNotSymlinkIfExists(pluginsRoot, 'Antigravity plugins dir');
  const hasDir = Boolean(pluginsRootStat);
  if (!binPath && !hasDir) {
    return { id: 'antigravity', harness: HARNESS_DISPLAY_LABELS.antigravity, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'antigravity',
      harness: HARNESS_DISPLAY_LABELS.antigravity,
      detected: true,
      binary: binPath || agyPluginDir,
      action: `would update to v${version} (mode=${antigravityMode})`,
    };
  }

  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_URL], opts.env);
  }

  const postCliPluginsStat = assertNotSymlinkIfExists(pluginsRoot, 'Antigravity plugins dir');
  const postCliPluginDirStat = assertNotSymlinkIfExists(agyPluginDir, 'Antigravity plugin dir');
  const hasRealBin = isExistingRegularExecutable(binPath);

  if (hasDir || postCliPluginsStat || postCliPluginDirStat || hasRealBin) {
    assertNoAncestorSymlinks(agyPluginDir, 'Antigravity plugin dir', home);
    assertNotSymlinkIfExists(agyPluginDir, 'Antigravity plugin dir');
    copyTreeFiltered(ROOT, agyPluginDir, home);
  }

  const agyStat = assertNotSymlinkIfExists(agyPluginDir, 'Antigravity plugin dir');
  const pluginSynced = Boolean(agyStat && agyStat.isDirectory());
  if (pluginSynced) {
    applyAntigravityPluginMode(agyPluginDir, antigravityMode, home);
    syncAntigravityGlobalRule(home, antigravityMode);
  }

  return {
    id: 'antigravity',
    harness: HARNESS_DISPLAY_LABELS.antigravity,
    detected: true,
    binary: binPath || agyPluginDir,
    action: pluginSynced
      ? `synced ~/.gemini/config/plugins/edgelord -> v${version} (mode=${antigravityMode})`
      : `CLI updated -> v${version} (mode=${antigravityMode})`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiRoot = path.join(home, '.gemini');
  const geminiExtRoot = path.join(geminiRoot, 'extensions');
  const extRootStat = assertNotSymlinkIfExists(geminiExtRoot, 'Gemini extensions dir');
  const hasDir = Boolean(extRootStat);
  if (!binPath && !hasDir) {
    return { id: 'gemini', harness: HARNESS_DISPLAY_LABELS.gemini, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'gemini', harness: HARNESS_DISPLAY_LABELS.gemini, detected: true, binary: binPath || geminiExtRoot, action: `would update to v${version}` };
  }

  const extDir = path.join(geminiExtRoot, 'edgelord');
  const geminiRootStat = assertNotSymlinkIfExists(geminiRoot, 'Gemini config dir');
  const hasRealBin = isExistingRegularExecutable(binPath);

  if (hasDir || geminiRootStat || hasRealBin) {
    assertNoAncestorSymlinks(extDir, 'Gemini extension dir', home);
    copyTreeFiltered(ROOT, extDir, home);
    return {
      id: 'gemini',
      harness: HARNESS_DISPLAY_LABELS.gemini,
      detected: true,
      binary: binPath || extDir,
      action: `synced ~/.gemini/extensions/edgelord -> v${version}`,
    };
  }

  return {
    id: 'gemini',
    harness: HARNESS_DISPLAY_LABELS.gemini,
    detected: true,
    binary: binPath || extDir,
    action: 'skipped (Gemini config dir not present)',
  };
}

function syncCopilotCli(binPath, home, version, opts) {
  const copilotRoot = (opts && opts.env && opts.env.COPILOT_HOME) || path.join(home, '.copilot');
  const rootStat = assertNotSymlinkIfExists(copilotRoot, 'Copilot config dir');
  const hasDir = Boolean(rootStat);
  if (!binPath && !hasDir) {
    return { id: 'copilot', harness: HARNESS_DISPLAY_LABELS.copilot, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'copilot',
      harness: HARNESS_DISPLAY_LABELS.copilot,
      detected: true,
      binary: binPath || copilotRoot,
      action: `would update to v${version}`,
    };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    const up = runCliSafe(binPath, ['plugin', 'update', 'edgelord@edgelord'], opts.env);
    if (!up.ok) runCliSafe(binPath, ['plugin', 'install', 'edgelord@edgelord'], opts.env);
    actions.push(`CLI updated -> v${version}`);
  }

  const postCliRootStat = assertNotSymlinkIfExists(copilotRoot, 'Copilot config dir');
  if (hasDir || postCliRootStat || isExistingRegularExecutable(binPath)) {
    const pluginsDir = path.join(copilotRoot, 'plugins');
    const pluginDir = path.join(pluginsDir, 'edgelord');
    assertNoAncestorSymlinks(pluginDir, 'Copilot plugin dir', home);
    assertNotSymlinkIfExists(copilotRoot, 'Copilot config dir');
    assertNotSymlinkIfExists(pluginsDir, 'Copilot plugins dir');
    assertNotSymlinkIfExists(pluginDir, 'Copilot plugin dir');
    copyTreeFiltered(ROOT, pluginDir, copilotRoot);
    actions.push(`synced plugins/edgelord -> v${version}`);
  }

  return {
    id: 'copilot',
    harness: HARNESS_DISPLAY_LABELS.copilot,
    detected: true,
    binary: binPath || copilotRoot,
    action: actions.join(' · ') || `updated to v${version}`,
  };
}

function syncPi(bins, home, version, opts) {
  const piBin = bins.pi || bins.omp;
  const piDir = path.join(home, '.pi', 'agent', 'extensions');
  const ompDir = path.join(home, '.omp', 'agent', 'extensions');
  const piStat = assertNotSymlinkIfExists(piDir, 'Pi extensions dir');
  const ompStat = assertNotSymlinkIfExists(ompDir, 'Oh My Pi extensions dir');
  const hasDir = Boolean(piStat || ompStat);
  if (!piBin && !hasDir) {
    return { id: 'pi', harness: HARNESS_DISPLAY_LABELS.pi, detected: false, action: 'skipped (not installed)' };
  }
  const detectedPath = piBin || (piStat ? piDir : ompDir);
  if (opts.dryRun) {
    return { id: 'pi', harness: HARNESS_DISPLAY_LABELS.pi, detected: true, binary: detectedPath, action: `would sync pi-extension -> v${version}` };
  }
  if (piBin) {
    const res = runCliSafe(piBin, ['install', ROOT], opts.env);
    return {
      id: 'pi',
      harness: HARNESS_DISPLAY_LABELS.pi,
      detected: true,
      binary: detectedPath,
      action: res.ok
        ? `synced pi-extension -> v${version}`
        : `CLI install failed (exit ${res.status})`,
    };
  }
  return {
    id: 'pi',
    harness: HARNESS_DISPLAY_LABELS.pi,
    detected: true,
    binary: detectedPath,
    action: 'detected extension dir (run pi/omp install to register)',
  };
}

function syncOpenCode(bins, home, version, opts) {
  const ocBin = bins.opencode || bins.kilo;
  const xdgConfig = (opts && opts.env && opts.env.XDG_CONFIG_HOME) || path.join(home, '.config');
  const ocRoot = path.join(xdgConfig, 'opencode');
  const ocDir = path.join(ocRoot, 'plugins');
  const rootStat = assertNotSymlinkIfExists(ocRoot, 'OpenCode config dir');
  if (!ocBin && !rootStat) {
    return { id: 'opencode', harness: HARNESS_DISPLAY_LABELS.opencode, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'opencode', harness: HARNESS_DISPLAY_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `would sync edgelord.mjs -> v${version}` };
  }
  if (opts.noHooks) {
    return { id: 'opencode', harness: HARNESS_DISPLAY_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: 'skipped hook plugin (--no-hooks)' };
  }
  assertNoAncestorSymlinks(ocDir, 'OpenCode plugins dir', xdgConfig);
  assertNotSymlinkIfExists(ocRoot, 'OpenCode config dir');
  assertNotSymlinkIfExists(ocDir, 'OpenCode plugins dir');
  const destFile = path.join(ocDir, 'edgelord.mjs');
  assertNotSymlinkIfExists(destFile, 'OpenCode plugin file');
  fs.mkdirSync(ocDir, { recursive: true });
  const srcFile = path.join(ROOT, '.opencode', 'plugins', 'edgelord.mjs');
  const srcContent = readRegularFileBounded(srcFile, MAX_CONFIG_BYTES, 'OpenCode plugin source', ROOT);
  writeAtomicNoFollow(destFile, srcContent, 'OpenCode plugin file', 0o644, ocRoot);
  return { id: 'opencode', harness: HARNESS_DISPLAY_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `synced edgelord.mjs -> v${version}` };
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    json: false,
    autoPull: false,
    mirrorSkills: false,
    noHooks: undefined,
    help: false,
    harnesses: undefined,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };

  const addHarnesses = (rawValue, flagName) => {
    const parsed = parseHarnessSelection(rawValue, flagName);
    if (!opts.harnesses) opts.harnesses = [];
    for (const id of parsed) {
      if (!opts.harnesses.includes(id)) opts.harnesses.push(id);
    }
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--pull') {
      opts.autoPull = true;
    } else if (arg === '--no-pull') {
      opts.autoPull = false;
    } else if (arg === '--mirror-skills') {
      opts.mirrorSkills = true;
    } else if (arg === '--no-mirror-skills') {
      opts.mirrorSkills = false;
    } else if (arg === '--no-hooks') {
      opts.noHooks = true;
    } else if (arg === '--hooks') {
      opts.noHooks = false;
    } else if (arg === '--harness' || arg === '--harnesses') {
      const nextVal = i + 1 < argv.length && !String(argv[i + 1]).startsWith('-') ? argv[++i] : '';
      addHarnesses(nextVal, arg);
    } else if (arg.startsWith('--harness=')) {
      addHarnesses(arg.slice('--harness='.length), '--harness');
    } else if (arg.startsWith('--harnesses=')) {
      addHarnesses(arg.slice('--harnesses='.length), '--harnesses');
    } else if (arg === '--sloptimize') {
      opts.sloptimizeMode = 'enabled';
    } else if (arg === '--no-sloptimize') {
      opts.sloptimizeMode = 'disabled';
    } else if (arg.startsWith('--sloptimize=')) {
      opts.sloptimizeMode = normalizeToolingMode(arg.slice('--sloptimize='.length), '--sloptimize', {
        allowEmpty: false,
      });
    } else if (arg === '--graph-nav') {
      opts.graphNavigationMode = 'enabled';
    } else if (arg === '--no-graph-nav') {
      opts.graphNavigationMode = 'disabled';
    } else if (arg.startsWith('--graph-nav=')) {
      opts.graphNavigationMode = normalizeToolingMode(arg.slice('--graph-nav='.length), '--graph-nav', {
        allowEmpty: false,
      });
    } else if (arg === '--antigravity-skills') {
      opts.antigravityMode = 'skills';
    } else if (arg === '--antigravity-agents') {
      opts.antigravityMode = 'agents';
    } else if (arg === '--antigravity-mode') {
      const nextVal = i + 1 < argv.length && !String(argv[i + 1]).startsWith('-') ? argv[++i] : '';
      opts.antigravityMode = normalizeAntigravityMode(nextVal, '--antigravity-mode', {
        requireValue: true,
      });
    } else if (arg.startsWith('--antigravity-mode=')) {
      opts.antigravityMode = normalizeAntigravityMode(
        arg.slice('--antigravity-mode='.length),
        '--antigravity-mode',
        { requireValue: true }
      );
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else {
      throw new Error(`Unknown installer option: ${String(arg).slice(0, 80)}`);
    }
  }
  return opts;
}

function formatHelpText() {
  return [
    'Usage: node scripts/install-all.js [options]',
    '',
    'Options:',
    '  --dry-run                                 Preview actions without modifying files',
    '  --json                                    Emit machine-readable JSON sync report',
    '  --pull                                    Opt-in git pull --ff-only origin main --tags on clean main branch before syncing',
    '  --no-pull                                 Skip git pull before syncing (default)',
    '  --mirror-skills                           Mirror EdgeLord skills into standalone ~/.claude/skills, ~/.codex/skills, and ~/.grok/skills',
    '  --no-hooks                                Skip eager per-persona hook/plugin activation (managed mode; also enabled by CREW_MANAGED_INSTALL=1)',
    '  --harness <id[,id...]>                    Sync only selected harness(es): claude, codex, copilot, grok, antigravity, gemini, pi, opencode, cursor (repeatable; alias: --harnesses)',
    '  --sloptimize[=auto|enabled|disabled]      Configure SlopTimize (st) policy (default: CREW_SLOPTIMIZE_MODE or auto)',
    '  --no-sloptimize                           Disable SlopTimize (st) token-savings prefixing',
    '  --graph-nav[=auto|enabled|disabled]       Configure CrewGraph (crew-graph) graph navigation policy (default: CREW_GRAPH_NAVIGATION_MODE or auto)',
    '  --no-graph-nav                            Disable graph navigation lazy-loading',
    '  --antigravity-mode=<skills|agents>        Configure Antigravity delegation mode (default: CREW_ANTIGRAVITY_MODE or skills)',
    '  --antigravity-skills                      Use 1x Antigravity skills mode (disables custom agents dir)',
    '  --antigravity-agents                      Restore native Antigravity custom agents directory (4x)',
    '  -h, --help                                Show this help message',
  ].join('\n');
}

function runIsolatedHarness(id, fn) {
  try {
    return fn();
  } catch (err) {
    const message = err && err.message ? err.message : String(err);
    return {
      id,
      harness: HARNESS_DISPLAY_LABELS[id] || id,
      detected: true,
      error: message,
      action: `failed: ${message}`,
    };
  }
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const autoPull = options.autoPull === true && !dryRun;
  const mirrorSkills = options.mirrorSkills === true;
  const noHooks =
    typeof options.noHooks === 'boolean'
      ? options.noHooks
      : String((env && env.CREW_MANAGED_INSTALL) || '').trim() === '1';
  const home = getHomeDir(env);

  const selectedHarnesses =
    options.harnesses !== undefined
      ? normalizeSelectedHarnesses(options.harnesses, '--harnesses')
      : options.harness !== undefined
        ? normalizeSelectedHarnesses(options.harness, '--harness')
        : null;
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const isSelected = (id) => !selectedSet || selectedSet.has(id);

  const tooling = resolveInstallerToolingOptions({ ...options, env });
  const toolingConfig = persistStandaloneToolingConfig(tooling, { env, dryRun });
  const antigravityMode = resolveAntigravityMode(options, env);

  const effectiveEnv = {
    ...env,
    CREW_SLOPTIMIZE_MODE: tooling.sloptimize,
    CREW_GRAPH_NAVIGATION_MODE: tooling.graphNavigation,
    CREW_ANTIGRAVITY_MODE: antigravityMode,
  };
  if (tooling.sloptimizePromptPath) {
    effectiveEnv.CREW_SLOPTIMIZE_PROMPT = tooling.sloptimizePromptPath;
  }
  if (tooling.graphNavigationPromptPath) {
    effectiveEnv.CREW_GRAPH_NAVIGATION_PROMPT = tooling.graphNavigationPromptPath;
  }
  if (tooling.sloptimize === 'disabled') {
    effectiveEnv.ST_DISABLED = '1';
  }

  let pullResult = { attempted: false, pulled: false, skipped: true, reason: 'autoPull disabled' };
  if (autoPull) {
    const gitBin = findBinaryOnPath('git', effectiveEnv);
    pullResult = maybeAutoPull(ROOT, gitBin, { env: effectiveEnv });
  }

  const version = readCurrentVersion();
  const commitSha = getLatestCommitSha();

  // Only probe binaries for selected harnesses so unselected harnesses have zero side effects.
  const bins = {
    claude: isSelected('claude') ? findBinaryOnPath('claude', effectiveEnv) : null,
    codex: isSelected('codex') ? findBinaryOnPath('codex', effectiveEnv) : null,
    copilot: isSelected('copilot') ? findBinaryOnPath('copilot', effectiveEnv) : null,
    grok: isSelected('grok') ? findBinaryOnPath('grok', effectiveEnv) : null,
    agy: isSelected('antigravity') ? findBinaryOnPath('agy', effectiveEnv) : null,
    gemini: isSelected('gemini') ? findBinaryOnPath('gemini', effectiveEnv) : null,
    pi: isSelected('pi') ? findBinaryOnPath('pi', effectiveEnv) : null,
    omp: isSelected('pi') ? findBinaryOnPath('omp', effectiveEnv) : null,
    opencode: isSelected('opencode') ? findBinaryOnPath('opencode', effectiveEnv) : null,
    kilo: isSelected('opencode') ? findBinaryOnPath('kilo', effectiveEnv) : null,
  };

  const opts = { env: effectiveEnv, dryRun, antigravityMode, mirrorSkills, noHooks };
  const presenceRegistry = registerPersonaPresence(opts);
  const results = [
    isSelected('claude')
      ? runIsolatedHarness('claude', () => syncClaudeCode(bins.claude, home, version, commitSha, opts))
      : makeSkippedHarnessResult('claude'),
    isSelected('codex')
      ? runIsolatedHarness('codex', () => syncCodex(bins.codex, home, version, opts))
      : makeSkippedHarnessResult('codex'),
    isSelected('grok')
      ? runIsolatedHarness('grok', () => syncGrok(bins.grok, home, version, commitSha, opts))
      : makeSkippedHarnessResult('grok'),
    isSelected('antigravity')
      ? runIsolatedHarness('antigravity', () => syncAntigravity(bins.agy, home, version, opts))
      : makeSkippedHarnessResult('antigravity'),
    isSelected('gemini')
      ? runIsolatedHarness('gemini', () => syncGeminiCli(bins.gemini, home, version, opts))
      : makeSkippedHarnessResult('gemini'),
    isSelected('copilot')
      ? runIsolatedHarness('copilot', () => syncCopilotCli(bins.copilot, home, version, opts))
      : makeSkippedHarnessResult('copilot'),
    isSelected('pi')
      ? runIsolatedHarness('pi', () => syncPi(bins, home, version, opts))
      : makeSkippedHarnessResult('pi'),
    isSelected('opencode')
      ? runIsolatedHarness('opencode', () => syncOpenCode(bins, home, version, opts))
      : makeSkippedHarnessResult('opencode'),
    isSelected('cursor')
      ? runIsolatedHarness('cursor', () =>
          syncCursorHarness({ rootDir: ROOT, pluginId: 'edgelord', version, env: effectiveEnv, home, dryRun, noHooks, syncItems: SYNC_ITEMS })
        )
      : makeSkippedHarnessResult('cursor'),
    presenceRegistry,
  ];

  return {
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    selectedHarnesses,
    mirrorSkills,
    noHooks,
    pull: pullResult,
    tooling,
    toolingConfig,
    antigravityMode,
    presenceRegistry,
    results,
  };
}

function formatSyncReport(report) {
  const lines = [
    `EdgeLord Multi-Harness Installer & Updater (v${report.version} · ${report.platform}${report.dryRun ? ' · DRY RUN' : ''})`,
    '─'.repeat(86),
  ];
  for (const r of report.results) {
    const icon = r.error ? '✗' : r.detected ? '✓' : '○';
    const label = r.harness || HARNESS_DISPLAY_LABELS[r.id] || r.id || 'Unknown';
    const name = label.padEnd(22, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(86));
  const harnessResults = report.results.filter((r) => r.harness !== 'Crew Presence Registry');
  const targetedResults = Array.isArray(report.selectedHarnesses)
    ? harnessResults.filter((r) => !r.skipped)
    : harnessResults;
  const updatedCount = targetedResults.filter((r) => r.detected && !r.error).length;
  lines.push(
    Array.isArray(report.selectedHarnesses)
      ? `  Harnesses updated : ${updatedCount} / ${targetedResults.length} selected agent harnesses detected (${report.selectedHarnesses.join(', ')})`
      : `  Harnesses updated : ${updatedCount} / ${harnessResults.length} compatible agent harnesses detected`
  );
  if (report.pull && (report.pull.attempted || report.pull.error)) {
    const pullMsg = report.pull.pulled
      ? 'updated from origin/main'
      : `failed (${report.pull.error || report.pull.reason || 'unknown error'})`;
    lines.push(`  Git pull          : ${pullMsg}`);
  }
  if (report.tooling) {
    lines.push(`  Tooling policy    : sloptimize=${report.tooling.sloptimize} · graph-nav=${report.tooling.graphNavigation}`);
  }
  if (report.toolingConfig) {
    lines.push(`  Tooling config    : ${report.toolingConfig.configFile}${report.dryRun ? ' (dry-run, not written)' : ''}`);
  }
  if (report.antigravityMode) {
    lines.push(`  Antigravity mode  : ${report.antigravityMode}`);
  }
  if (report.presenceRegistry) {
    lines.push(`  Presence registry : ${report.presenceRegistry.targetFile}${report.dryRun ? ' (dry-run, not written)' : ''}`);
  }
  return lines.join('\n');
}

if (require.main === module) {
  let cliOpts;
  try {
    cliOpts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }
  if (cliOpts.help) {
    process.stdout.write(formatHelpText() + '\n');
    process.exit(0);
  }

  let report;
  try {
    report = syncAllHarnesses({
      dryRun: cliOpts.dryRun,
      autoPull: cliOpts.autoPull,
      mirrorSkills: cliOpts.mirrorSkills,
      noHooks: cliOpts.noHooks,
      harnesses: cliOpts.harnesses,
      sloptimizeMode: cliOpts.sloptimizeMode,
      graphNavigationMode: cliOpts.graphNavigationMode,
      antigravityMode: cliOpts.antigravityMode,
    });
  } catch (err) {
    process.stderr.write(`${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }
  if (cliOpts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
}

module.exports = {
  SUPPORTED_HARNESS_IDS,
  HARNESS_DISPLAY_LABELS,
  SYNC_ITEMS,
  CLAUDE_DEFAULT_IMPORT_LINE,
  CLAUDE_BRIDGE_START,
  CLAUDE_BRIDGE_END,
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  hasClaudeDefaultImport,
  syncSecondaryClaudeMdHygiene,
  syncSingleClaudeConfigRoot,
  parseHarnessSelection,
  normalizeSelectedHarnesses,
  syncCursorHarness,
  mergeCursorHooksJson,
  resolveWindowsPathExts,
  validateWindowsCmdArg,
  buildWindowsCmdInvocation,
  findBinaryOnPath,
  runCliSafe,
  copyTreeFiltered,
  maybeAutoPull,
  mergeGrokEnabledPluginsToml,
  readAndValidatePersonaManifest,
  registerPersonaPresence,
  parseCliArgs,
  formatHelpText,
  normalizeToolingMode,
  resolveInstallerToolingOptions,
  persistStandaloneToolingConfig,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
  syncClaudeCode,
  syncCodex,
  syncGrok,
  syncAntigravity,
  syncGeminiCli,
  syncCopilotCli,
  syncPi,
  syncOpenCode,
  syncAllHarnesses,
  formatSyncReport,
};
