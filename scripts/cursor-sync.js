'use strict';
// Cross-platform Cursor IDE / CLI sync helper (scripts/cursor-sync.js).
// Zero external dependencies, zero shell interpolation, fail-closed symlink checks,
// and idempotent multi-persona merging into ~/.cursor/hooks.json.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
  parsePlainJsonObject,
  copyTreeSafe,
} = require('../lib/fs-safe');

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|Shell|Bash' },
];

const MAX_HOOKS_JSON_BYTES = 1024 * 1024;
const MAX_SINGLE_SYNC_FILE_BYTES = 2 * 1024 * 1024;
const ALLOWED_WIN_PATHEXT = new Set(['.cmd', '.exe', '.bat', '.com']);
const DEFAULT_WIN_PATHEXT = ['.cmd', '.exe', '.bat'];
const EXCLUDED_SYNC_REL_PREFIXES = [
  '.crew/flashmob',
  '.github/workflows',
  'scripts/build-assets.py',
];

function isExcludedSyncPath(srcRoot, candidatePath) {
  const rel = path.relative(srcRoot, candidatePath).split(path.sep).join('/');
  if (!rel || rel.startsWith('..')) return false;
  for (const prefix of EXCLUDED_SYNC_REL_PREFIXES) {
    if (rel === prefix || rel.startsWith(`${prefix}/`)) return true;
  }
  return false;
}

function resolveWindowsCursorExts(pathext) {
  if (typeof pathext !== 'string' || !pathext.trim()) {
    return [...DEFAULT_WIN_PATHEXT];
  }
  const filtered = [];
  for (const part of pathext.split(';')) {
    const ext = part.trim().toLowerCase();
    if (!ext || ext === '.ps1' || !ALLOWED_WIN_PATHEXT.has(ext)) continue;
    if (!filtered.includes(ext)) filtered.push(ext);
  }
  return filtered.length > 0 ? filtered : [...DEFAULT_WIN_PATHEXT];
}

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env) {
  if (env && Object.prototype.hasOwnProperty.call(env, 'PATH') && env.PATH === '') {
    return null;
  }
  const isWin = process.platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const pathSep = isWin ? ';' : ':';
  const rawDirs = ((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin')]
    : ['/usr/local/bin', '/opt/homebrew/bin', path.join(home, '.local', 'bin')];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const names = isWin
    ? resolveWindowsCursorExts(env && env.PATHEXT).flatMap((ext) => [`cursor${ext}`, `cursor-agent${ext}`])
    : ['cursor', 'cursor-agent'];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  const base = existing && typeof existing === 'object' && !Array.isArray(existing) ? { ...existing } : {};
  base.version = 1;
  const hooks = base.hooks && typeof base.hooks === 'object' && !Array.isArray(base.hooks)
    ? { ...base.hooks }
    : {};
  const adapterPath = path.join(pluginDir, 'hooks', 'cursor-adapter.js');
  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker) && item._crewPersona !== pluginId;
    });
    const entry = {
      command: `node "${adapterPath}" ${spec.event}`,
      timeout: 10,
    };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function syncCursorHarness({ rootDir, pluginId, version, env = process.env, home, dryRun = false, noHooks = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);
  let hasDir = false;
  try {
    fs.lstatSync(cursorRoot);
    hasDir = true;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }

  if (!binPath && !hasDir) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: false,
      status: 'skipped',
      pruned: [],
      targets: [],
      copiedCount: 0,
      action: 'skipped (not installed)',
    };
  }

  if (dryRun) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      pruned: [],
      targets: [cursorRoot],
      copiedCount: 0,
      action: `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  assertNoAncestorSymlinks(cursorRoot, 'cursor root', resolvedHome);
  assertNotSymlinkIfExists(cursorRoot, 'cursor root');
  fs.mkdirSync(cursorRoot, { recursive: true });

  const pluginsDir = path.join(cursorRoot, 'plugins');
  const pluginDest = path.join(pluginsDir, pluginId);
  assertNoAncestorSymlinks(pluginDest, 'cursor plugin dir', cursorRoot);
  assertNotSymlinkIfExists(pluginsDir, 'cursor plugins dir');
  assertNotSymlinkIfExists(pluginDest, 'cursor plugin dir');
  assertNoSymlinksInTree(pluginDest, 'cursor plugin dir');
  fs.mkdirSync(pluginDest, { recursive: true });

  const defaultItems = [
    'AGENTS.md',
    'README.md',
    'package.json',
    'crew-persona.json',
    '.cursor-plugin',
    'rules',
    'skills',
    'agents',
    'hooks',
    'lib',
    'assets',
  ];
  const items = syncItems.length > 0 ? syncItems : defaultItems;
  const copyFilter = (candidatePath) => !isExcludedSyncPath(rootDir, candidatePath);

  let copiedCount = 0;
  for (const item of items) {
    const src = path.join(rootDir, item);
    if (isExcludedSyncPath(rootDir, src)) continue;
    let srcStat;
    try {
      srcStat = fs.lstatSync(src);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw err;
    }
    if (srcStat.isSymbolicLink()) {
      throw new Error(`Refusing symlink at cursor plugin source: ${src}`);
    }
    copyTreeSafe(src, path.join(pluginDest, item), `cursor plugin item ${item}`, cursorRoot, { filter: copyFilter });
    copiedCount++;
  }

  // Sync skills into ~/.cursor/skills/<skill-name>
  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    assertNoAncestorSymlinks(destSkills, 'cursor skills dir', cursorRoot);
    assertNotSymlinkIfExists(destSkills, 'cursor skills dir');
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
      const skillSrc = path.join(srcSkills, ent.name);
      if (!fs.existsSync(path.join(skillSrc, 'SKILL.md'))) continue;
      const target = path.join(destSkills, ent.name);
      assertNoAncestorSymlinks(target, 'cursor skill dir', cursorRoot);
      assertNoSymlinksInTree(target, 'cursor skill dir');
      copyTreeSafe(skillSrc, target, `cursor skill ${ent.name}`, cursorRoot);
    }
  }

  // Sync agents into ~/.cursor/agents/
  const srcAgents = path.join(rootDir, 'agents');
  if (fs.existsSync(srcAgents)) {
    const destAgents = path.join(cursorRoot, 'agents');
    assertNoAncestorSymlinks(destAgents, 'cursor agents dir', cursorRoot);
    assertNotSymlinkIfExists(destAgents, 'cursor agents dir');
    assertNoSymlinksInTree(destAgents, 'cursor agents dir');
    fs.mkdirSync(destAgents, { recursive: true });
    for (const ent of fs.readdirSync(srcAgents, { withFileTypes: true })) {
      if (ent.isSymbolicLink() || !ent.isFile() || !ent.name.endsWith('.md')) continue;
      const srcFile = path.join(srcAgents, ent.name);
      const target = path.join(destAgents, ent.name);
      const content = readRegularFileBounded(srcFile, MAX_SINGLE_SYNC_FILE_BYTES, `cursor agent source ${ent.name}`, rootDir);
      writeAtomicNoFollow(target, content, `cursor agent file ${ent.name}`, 0o644, cursorRoot);
    }
  }

  // Sync Cursor MDC rule into ~/.cursor/rules/<pluginId>.mdc
  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    assertNoAncestorSymlinks(destRules, 'cursor rules dir', cursorRoot);
    assertNotSymlinkIfExists(destRules, 'cursor rules dir');
    assertNoSymlinksInTree(destRules, 'cursor rules dir');
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (ent.isSymbolicLink() || !ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const srcFile = path.join(srcRules, ent.name);
      const target = path.join(destRules, ent.name);
      const content = readRegularFileBounded(srcFile, MAX_SINGLE_SYNC_FILE_BYTES, `cursor rule source ${ent.name}`, rootDir);
      writeAtomicNoFollow(target, content, `cursor rule file ${ent.name}`, 0o644, cursorRoot);
    }
  }

  // Idempotently merge Cursor hooks into ~/.cursor/hooks.json (preserving sibling personas & user hooks; fail closed on corrupt JSON).
  // Skip hook registration when managed/noHooks mode is active.
  if (!noHooks) {
    const hooksFile = path.join(cursorRoot, 'hooks.json');
    assertNoAncestorSymlinks(hooksFile, 'cursor hooks.json', cursorRoot);
    assertNotSymlinkIfExists(hooksFile, 'cursor hooks.json');
    const rawHooks = readRegularFileBoundedIfExists(hooksFile, MAX_HOOKS_JSON_BYTES, 'cursor hooks.json', cursorRoot);
    const existingHooks = rawHooks !== null ? parsePlainJsonObject(rawHooks, 'cursor hooks.json') : {};
    const mergedHooks = mergeCursorHooksJson(existingHooks, pluginId, pluginDest);
    writeAtomicNoFollow(hooksFile, JSON.stringify(mergedHooks, null, 2) + '\n', 'cursor hooks.json', 0o600, cursorRoot);
  }

  return {
    harness: 'Cursor',
    id: 'cursor',
    detected: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    pruned: [],
    targets: [pluginDest],
    copiedCount,
    action: noHooks
      ? `synced plugin, rules, skills & agents (--no-hooks) -> v${version}`
      : `synced plugin, rules, skills, agents & hooks -> v${version}`,
  };
}

module.exports = {
  CURSOR_EVENTS,
  resolveCursorRoot,
  findCursorBinary,
  mergeCursorHooksJson,
  syncCursorHarness,
};
