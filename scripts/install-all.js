#!/usr/bin/env node
'use strict';

const { migrateCodexConfig } = require('./codex-config');
// Cross-platform (Windows, macOS, Linux) auto-discovery installer & updater for EdgeLord.
// Finds all installed local AI coding agent harnesses compatible with EdgeLord (Claude Code,
// Codex, GitHub Copilot CLI, Grok CLI, Antigravity CLI, Gemini CLI, Pi, Oh My Pi, OpenCode,
// Kilo Code) and updates their plugins/caches/registries for seamless Singleton or Multi-Peer Ensemble coexistence.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const {
  MAX_DESCRIPTOR_BYTES,
  resolveCrewConfigDir,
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

const SYNC_ITEMS = [
  'AGENTS.md',
  'README.md',
  'SPEC.md',
  'CREW_PROTOCOL.md',
  'crew-persona.json',
  'package.json',
  'plugin.json',
  'gemini-extension.json',
  '.crew',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'assets',
];

let presenceWriteNonce = 0;

function readAndValidatePersonaManifest(rootDir = ROOT) {
  const manifestPath = path.join(rootDir, 'crew-persona.json');
  const st = fs.lstatSync(manifestPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error('crew-persona.json must be a regular file (not a symlink)');
  }
  if (st.size <= 0 || st.size > MAX_DESCRIPTOR_BYTES) {
    throw new Error(`crew-persona.json exceeds ${MAX_DESCRIPTOR_BYTES}-byte limit`);
  }
  const rawText = fs.readFileSync(manifestPath, 'utf8');
  const parsed = JSON.parse(rawText);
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

function assertNotSymlinkIfExists(targetPath, label) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to write through symlink (${label}): ${targetPath}`);
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
}

function registerPersonaPresence(opts = {}) {
  const env = opts.env || process.env;
  const dryRun = Boolean(opts.dryRun);
  const rootDir = opts.rootDir || ROOT;
  const manifest = readAndValidatePersonaManifest(rootDir);
  const crewDir = resolveCrewConfigDir(env);
  const registryDir = path.join(crewDir, 'registry');
  const personasDir = path.join(registryDir, 'personas');
  const targetFile = path.join(personasDir, `${manifest.id}.json`);
  const presenceFile = path.join(registryDir, 'presence.jsonl');

  if (dryRun) {
    return {
      harness: 'Crew Presence Registry',
      detected: true,
      targetFile,
      presenceFile,
      action: `would register ${manifest.id} -> ${targetFile}`,
    };
  }

  assertNotSymlinkIfExists(crewDir, 'CREW_CONFIG_DIR');
  assertNotSymlinkIfExists(registryDir, 'registry dir');
  assertNotSymlinkIfExists(personasDir, 'personas dir');
  assertNotSymlinkIfExists(targetFile, 'persona descriptor');
  assertNotSymlinkIfExists(presenceFile, 'presence.jsonl');

  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });

  const descriptorPayload = JSON.stringify(manifest, null, 2) + '\n';
  if (Buffer.byteLength(descriptorPayload, 'utf8') > MAX_DESCRIPTOR_BYTES) {
    throw new Error(`Persona descriptor exceeds ${MAX_DESCRIPTOR_BYTES}-byte limit`);
  }
  const tmpFile = path.join(
    personasDir,
    `.${manifest.id}.${process.pid}.${Date.now()}-${++presenceWriteNonce}.tmp`
  );
  fs.writeFileSync(tmpFile, descriptorPayload, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpFile, targetFile);

  const eventRecord = {
    tsIso: new Date().toISOString(),
    event: 'installed',
    id: manifest.id,
    handle: manifest.handle,
    version: manifest.version,
    pipelinePriority: manifest.pipelinePriority,
    storeFile: manifest.storeFile,
  };
  const eventLine = JSON.stringify(eventRecord).replace(/[\r\n]/g, '') + '\n';
  if (Buffer.byteLength(eventLine, 'utf8') >= 4096) {
    throw new Error('Presence JSONL event exceeds 4096-byte limit');
  }
  fs.appendFileSync(presenceFile, eventLine, { encoding: 'utf8', mode: 0o600 });

  return {
    harness: 'Crew Presence Registry',
    detected: true,
    targetFile,
    presenceFile,
    action: `registered ${manifest.id} -> ${targetFile}`,
  };
}

function readCurrentVersion() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version || '0.1.1';
  } catch {
    return '0.1.1';
  }
}

function getHomeDir(env = process.env) {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function findBinaryOnPath(binaryName, env = process.env) {
  const isWin = process.platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = (env.PATH || '').split(pathSep).filter(Boolean);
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
  const exts = isWin
    ? (env.PATHEXT ? env.PATHEXT.split(';').filter(Boolean) : ['.exe', '.cmd', '.bat', '.ps1'])
    : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (st.isFile()) return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function runCliSafe(binPath, args, env = process.env, timeoutMs = 25000) {
  if (!binPath || !Array.isArray(args)) return { ok: false, status: -1, stdout: '', stderr: 'invalid command' };
  const isWinCmd = process.platform === 'win32' && /\.(cmd|bat)$/i.test(binPath);
  const res = spawnSync(binPath, args, {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    shell: isWinCmd,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function copyTreeFiltered(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const item of SYNC_ITEMS) {
    const srcPath = path.join(srcDir, item);
    if (!fs.existsSync(srcPath)) continue;
    const destPath = path.join(destDir, item);
    fs.cpSync(srcPath, destPath, { recursive: true, force: true });
  }
}

function getLatestCommitSha() {
  const gitBin = findBinaryOnPath('git');
  if (!gitBin) return '';
  const res = runCliSafe(gitBin, ['rev-parse', 'HEAD'], process.env, 5000);
  return res.ok ? res.stdout.slice(0, 40) : '';
}

/**
 * Safely merges a plugin ID into the `[plugins]` section's `enabled = [...]` array in Grok's config.toml,
 * supporting both single-line and multi-line arrays and collapsing duplicate `enabled` keys under `[plugins]`.
 */
function mergeGrokEnabledPluginsToml(tomlContent, pluginId = 'edgelord') {
  const safePluginId = String(pluginId || '').trim();
  if (!/^[a-z0-9-]+$/.test(safePluginId)) {
    throw new Error(`Invalid Grok plugin ID "${pluginId}": must match ^[a-z0-9-]+$`);
  }
  const text = String(tomlContent || '');
  if (!/^\[plugins\]\s*$/m.test(text)) {
    return (text.trimEnd() ? text.trimEnd() + '\n\n' : '') + `[plugins]\nenabled = ["${safePluginId}"]\n`;
  }

  const lines = text.split('\n');
  const collected = new Set();

  // Pass 1: gather existing plugin IDs from any single-line, multi-line, or orphaned array lines in [plugins].
  let inPlugins = false;
  let inEnabledArray = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^\[.+\]$/.test(trimmed)) {
      inPlugins = trimmed === '[plugins]';
      inEnabledArray = false;
      continue;
    }
    if (!inPlugins) continue;

    if (!inEnabledArray && /^enabled\s*=\s*\[/.test(trimmed)) {
      const afterEq = trimmed.slice(trimmed.indexOf('['));
      const matches = afterEq.match(/"([^"]+)"|'([^']+)'/g) || [];
      for (const m of matches) {
        const clean = m.slice(1, -1).trim();
        if (clean) collected.add(clean);
      }
      if (!afterEq.includes(']')) inEnabledArray = true;
      continue;
    }

    const isOrphanedItem = /^(?:["'][^"']+["']\s*,?\s*)+$/.test(trimmed) || trimmed === ']';
    if (inEnabledArray || isOrphanedItem) {
      const matches = trimmed.match(/"([^"]+)"|'([^']+)'/g) || [];
      for (const m of matches) {
        const clean = m.slice(1, -1).trim();
        if (clean) collected.add(clean);
      }
      if (trimmed.includes(']')) inEnabledArray = false;
    }
  }

  collected.add(safePluginId);
  const formattedArray = `enabled = [${[...collected].map((p) => `"${p}"`).join(', ')}]`;

  // Pass 2: rewrite [plugins] with a single canonical enabled = [...] line.
  const out = [];
  inPlugins = false;
  inEnabledArray = false;
  let insertedEnabledLine = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^\[.+\]$/.test(trimmed)) {
      if (inPlugins && !insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      inPlugins = trimmed === '[plugins]';
      inEnabledArray = false;
      out.push(line);
      continue;
    }
    if (inPlugins && !inEnabledArray && /^enabled\s*=\s*\[/.test(trimmed)) {
      if (!insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      if (!trimmed.slice(trimmed.indexOf('[')).includes(']')) {
        inEnabledArray = true;
      }
      continue;
    }
    if (inPlugins && (inEnabledArray || /^(?:["'][^"']+["']\s*,?\s*)+$/.test(trimmed) || trimmed === ']')) {
      if (trimmed.includes(']')) inEnabledArray = false;
      continue;
    }
    out.push(line);
  }

  if (inPlugins && !insertedEnabledLine) {
    out.push(formattedArray);
  }
  return out.join('\n').replace(/\n+$/, '\n');
}

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const claudeRoot = opts.env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  const pluginsRoot = path.join(claudeRoot, 'plugins');
  const hasDir = fs.existsSync(claudeRoot);
  if (!binPath && !hasDir) return { harness: 'Claude Code', detected: false, action: 'skipped (not installed)' };
  if (opts.dryRun) {
    return { harness: 'Claude Code', detected: true, binary: binPath || claudeRoot, action: `would update to v${version}` };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'marketplace', 'update', 'edgelord'], opts.env);
    const up = runCliSafe(binPath, ['plugin', 'update', 'edgelord@edgelord'], opts.env);
    if (!up.ok) {
      runCliSafe(binPath, ['plugin', 'install', 'edgelord@edgelord'], opts.env);
    }
    actions.push('CLI updated');
  }

  if (fs.existsSync(claudeRoot)) {
    fs.mkdirSync(pluginsRoot, { recursive: true });
    const nowIso = new Date().toISOString();
    const mpDir = path.join(pluginsRoot, 'marketplaces', 'edgelord');
    copyTreeFiltered(ROOT, mpDir);

    const cacheParent = path.join(pluginsRoot, 'cache', 'edgelord', 'edgelord');
    const targetCacheDir = path.join(cacheParent, version);
    copyTreeFiltered(ROOT, targetCacheDir);
    if (fs.existsSync(cacheParent)) {
      for (const sub of fs.readdirSync(cacheParent)) {
        const subPath = path.join(cacheParent, sub);
        if (sub !== version && fs.statSync(subPath).isDirectory()) {
          copyTreeFiltered(ROOT, subPath);
        }
      }
    }

    const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
    try {
      const known = fs.existsSync(knownMpFile) ? JSON.parse(fs.readFileSync(knownMpFile, 'utf8')) : {};
      known.edgelord = {
        source: { source: 'github', repo: REPO_SLUG },
        installLocation: mpDir,
        lastUpdated: nowIso,
      };
      fs.writeFileSync(knownMpFile, JSON.stringify(known, null, 2) + '\n');
    } catch { /* best-effort */ }

    const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
    try {
      const data = fs.existsSync(installedFile) ? JSON.parse(fs.readFileSync(installedFile, 'utf8')) : { version: 2, plugins: {} };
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
      fs.writeFileSync(installedFile, JSON.stringify(data, null, 2) + '\n');
    } catch { /* best-effort */ }

    const settingsFile = path.join(claudeRoot, 'settings.json');
    try {
      const s = fs.existsSync(settingsFile) ? JSON.parse(fs.readFileSync(settingsFile, 'utf8')) : {};
      s.enabledPlugins = s.enabledPlugins || {};
      s.enabledPlugins['edgelord@edgelord'] = true;
      s.extraKnownMarketplaces = s.extraKnownMarketplaces || {};
      s.extraKnownMarketplaces.edgelord = {
        source: { source: 'github', repo: REPO_SLUG },
      };
      fs.writeFileSync(settingsFile, JSON.stringify(s, null, 2) + '\n');
    } catch { /* best-effort */ }

    actions.push(`cache & marketplace synced -> v${version}`);
  }

  return { harness: 'Claude Code', detected: true, binary: binPath || claudeRoot, action: actions.join(' · ') };
}

function syncCodex(binPath, home, version, opts) {
  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  const hasDir = fs.existsSync(codexRoot);
  if (!binPath && !hasDir) return { harness: 'OpenAI Codex', detected: false, action: 'skipped (not installed)' };
  if (opts.dryRun) {
    return { harness: 'OpenAI Codex', detected: true, binary: binPath || codexRoot, action: `would update to v${version}` };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'add', 'edgelord@edgelord'], opts.env);
  }

  const cacheParent = path.join(codexRoot, 'plugins', 'cache', 'edgelord', 'edgelord');
  if (fs.existsSync(codexRoot)) {
    const targetCacheDir = path.join(cacheParent, version);
    copyTreeFiltered(ROOT, targetCacheDir);
    if (fs.existsSync(cacheParent)) {
      for (const sub of fs.readdirSync(cacheParent)) {
        const subPath = path.join(cacheParent, sub);
        if (sub !== version && fs.statSync(subPath).isDirectory()) {
          copyTreeFiltered(ROOT, subPath);
        }
      }
    }

    const configToml = path.join(codexRoot, 'config.toml');
    try {
      let toml = fs.existsSync(configToml) ? fs.readFileSync(configToml, 'utf8') : '';
      let changed = false;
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
      if (changed) fs.writeFileSync(configToml, toml, 'utf8');
    } catch { /* best-effort */ }

    actions.push(`cache & config synced -> v${version}`);
  }

  return { harness: 'OpenAI Codex', detected: true, binary: binPath || codexRoot, action: actions.join(' · ') || `updated to v${version}` };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const hasDir = fs.existsSync(grokRoot);
  if (!binPath && !hasDir) return { harness: 'Grok CLI', detected: false, action: 'skipped (not installed)' };
  if (opts.dryRun) {
    return { harness: 'Grok CLI', detected: true, binary: binPath || grokRoot, action: `would update to v${version}` };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.env);
  }

  if (fs.existsSync(grokRoot)) {
    const nowIso = new Date().toISOString();
    const installedDir = path.join(grokRoot, 'installed-plugins');
    fs.mkdirSync(installedDir, { recursive: true });
    const entries = fs.readdirSync(installedDir).filter((e) => e === 'edgelord' || e.startsWith('edgelord-'));
    const targetFolder = entries[0] || 'edgelord-local';
    const targetPath = path.join(installedDir, targetFolder);
    copyTreeFiltered(ROOT, targetPath);

    const regFile = path.join(installedDir, 'registry.json');
    try {
      const reg = fs.existsSync(regFile) ? JSON.parse(fs.readFileSync(regFile, 'utf8')) : { version: 1, repos: {} };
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
      fs.writeFileSync(regFile, JSON.stringify(reg, null, 2) + '\n', 'utf8');
    } catch { /* best-effort */ }
    actions.push(`synced ${targetFolder} -> v${version}`);

    const cfgFile = path.join(grokRoot, 'config.toml');
    try {
      const raw = fs.existsSync(cfgFile) ? fs.readFileSync(cfgFile, 'utf8') : '';
      const merged = mergeGrokEnabledPluginsToml(raw, 'edgelord');
      if (merged !== raw) {
        fs.writeFileSync(cfgFile, merged, 'utf8');
        actions.push('enabled in config.toml');
      }
    } catch { /* best-effort */ }
  }

  return { harness: 'Grok CLI', detected: true, binary: binPath || grokRoot, action: actions.join(' · ') || `updated to v${version}` };
}

function syncAntigravity(binPath, home, version, opts = {}) {
  const agyPluginDir = path.join(home, '.gemini', 'config', 'plugins', 'edgelord');
  const pluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const hasDir = fs.existsSync(pluginsRoot);
  const antigravityMode = resolveAntigravityMode(opts, opts.env);
  if (!binPath && !hasDir) return { harness: 'Antigravity CLI', detected: false, action: 'skipped (not installed)' };
  if (opts.dryRun) {
    return {
      harness: 'Antigravity CLI',
      detected: true,
      binary: binPath || agyPluginDir,
      action: `would update to v${version} (mode=${antigravityMode})`,
    };
  }

  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_URL], opts.env);
  }
  if (hasDir || fs.existsSync(agyPluginDir)) {
    assertNotSymlinkIfExists(agyPluginDir, 'Antigravity plugin dir');
    copyTreeFiltered(ROOT, agyPluginDir);
  }
  let pluginSynced = false;
  try {
    pluginSynced = fs.lstatSync(agyPluginDir).isSymbolicLink() || fs.existsSync(agyPluginDir);
  } catch {
    pluginSynced = false;
  }
  if (pluginSynced) {
    applyAntigravityPluginMode(agyPluginDir, antigravityMode);
    syncAntigravityGlobalRule(home, antigravityMode);
  }
  return {
    harness: 'Antigravity CLI',
    detected: true,
    binary: binPath || agyPluginDir,
    action: pluginSynced
      ? `synced ~/.gemini/config/plugins/edgelord -> v${version} (mode=${antigravityMode})`
      : `CLI updated -> v${version} (mode=${antigravityMode})`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiExtRoot = path.join(home, '.gemini', 'extensions');
  const hasDir = fs.existsSync(geminiExtRoot);
  if (!binPath && !hasDir) return { harness: 'Gemini CLI', detected: false, action: 'skipped (not installed)' };
  if (opts.dryRun) {
    return { harness: 'Gemini CLI', detected: true, binary: binPath || geminiExtRoot, action: `would update to v${version}` };
  }

  const extDir = path.join(geminiExtRoot, 'edgelord');
  if (fs.existsSync(path.join(home, '.gemini'))) {
    copyTreeFiltered(ROOT, extDir);
  }
  return { harness: 'Gemini CLI', detected: true, binary: binPath || extDir, action: `synced ~/.gemini/extensions/edgelord -> v${version}` };
}

function syncCopilotCli(binPath, version, opts) {
  if (!binPath) return { harness: 'GitHub Copilot CLI', detected: false, action: 'skipped (not installed)' };
  if (opts.dryRun) {
    return { harness: 'GitHub Copilot CLI', detected: true, binary: binPath, action: `would update to v${version}` };
  }
  runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
  const up = runCliSafe(binPath, ['plugin', 'update', 'edgelord@edgelord'], opts.env);
  if (!up.ok) runCliSafe(binPath, ['plugin', 'install', 'edgelord@edgelord'], opts.env);
  return { harness: 'GitHub Copilot CLI', detected: true, binary: binPath, action: `CLI updated -> v${version}` };
}

function syncPiAndOpenCode(bins, home, version, opts) {
  const results = [];
  const piBin = bins.pi || bins.omp;
  const piDir = path.join(home, '.pi', 'agent', 'extensions');
  if (piBin || fs.existsSync(piDir)) {
    if (opts.dryRun) {
      results.push({ harness: 'Pi / Oh My Pi', detected: true, binary: piBin || piDir, action: `would sync pi-extension -> v${version}` });
    } else {
      if (piBin) runCliSafe(piBin, ['install', ROOT], opts.env);
      results.push({ harness: 'Pi / Oh My Pi', detected: true, binary: piBin || piDir, action: `synced pi-extension -> v${version}` });
    }
  } else {
    results.push({ harness: 'Pi / Oh My Pi', detected: false, action: 'skipped (not installed)' });
  }

  const ocBin = bins.opencode || bins.kilo;
  const ocDir = path.join(home, '.config', 'opencode', 'plugins');
  if (ocBin || fs.existsSync(path.join(home, '.config', 'opencode'))) {
    if (opts.dryRun) {
      results.push({ harness: 'OpenCode / Kilo', detected: true, binary: ocBin || ocDir, action: `would sync edgelord.mjs -> v${version}` });
    } else {
      fs.mkdirSync(ocDir, { recursive: true });
      fs.copyFileSync(path.join(ROOT, '.opencode', 'plugins', 'edgelord.mjs'), path.join(ocDir, 'edgelord.mjs'));
      results.push({ harness: 'OpenCode / Kilo', detected: true, binary: ocBin || ocDir, action: `synced edgelord.mjs -> v${version}` });
    }
  } else {
    results.push({ harness: 'OpenCode / Kilo', detected: false, action: 'skipped (not installed)' });
  }

  return results;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    json: false,
    autoPull: true,
    help: false,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--no-pull') {
      opts.autoPull = false;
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
    '  --no-pull                                 Skip git pull --ff-only before syncing',
    '  --sloptimize[=auto|enabled|disabled]      Configure SlopTimize (st) policy (default: CREW_SLOPTIMIZE_MODE or auto)',
    '  --no-sloptimize                           Disable SlopTimize (st) token-savings prefixing',
    '  --graph-nav[=auto|enabled|disabled]       Configure RustyGraphify graph navigation policy (default: CREW_GRAPH_NAVIGATION_MODE or auto)',
    '  --no-graph-nav                            Disable graph navigation lazy-loading',
    '  --antigravity-mode=<skills|agents>        Configure Antigravity delegation mode (default: CREW_ANTIGRAVITY_MODE or skills)',
    '  --antigravity-skills                      Use 1x Antigravity skills mode (disables custom agents dir)',
    '  --antigravity-agents                      Restore native Antigravity custom agents directory (4x)',
    '  -h, --help                                Show this help message',
  ].join('\n');
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const autoPull = options.autoPull !== false && !dryRun;
  const home = getHomeDir(env);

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

  const gitBin = findBinaryOnPath('git', effectiveEnv);
  if (autoPull && gitBin && fs.existsSync(path.join(ROOT, '.git'))) {
    const statusRes = runCliSafe(gitBin, ['status', '--porcelain'], effectiveEnv, 5000);
    if (statusRes.ok && statusRes.stdout === '') {
      runCliSafe(gitBin, ['pull', '--ff-only', 'origin', 'main', '--tags'], effectiveEnv, 15000);
    }
  }

  const version = readCurrentVersion();
  const commitSha = getLatestCommitSha();

  const bins = {
    claude: findBinaryOnPath('claude', effectiveEnv),
    codex: findBinaryOnPath('codex', effectiveEnv),
    copilot: findBinaryOnPath('copilot', effectiveEnv),
    grok: findBinaryOnPath('grok', effectiveEnv),
    agy: findBinaryOnPath('agy', effectiveEnv),
    gemini: findBinaryOnPath('gemini', effectiveEnv),
    pi: findBinaryOnPath('pi', effectiveEnv),
    omp: findBinaryOnPath('omp', effectiveEnv),
    opencode: findBinaryOnPath('opencode', effectiveEnv),
    kilo: findBinaryOnPath('kilo', effectiveEnv),
  };

  const opts = { env: effectiveEnv, dryRun, antigravityMode };
  const presenceRegistry = registerPersonaPresence(opts);
  const results = [
    syncClaudeCode(bins.claude, home, version, commitSha, opts),
    syncCodex(bins.codex, home, version, opts),
    syncGrok(bins.grok, home, version, commitSha, opts),
    syncAntigravity(bins.agy, home, version, opts),
    syncGeminiCli(bins.gemini, home, version, opts),
    syncCopilotCli(bins.copilot, version, opts),
    ...syncPiAndOpenCode(bins, home, version, opts),
    syncCursorHarness({ rootDir: ROOT, pluginId: 'edgelord', version, env: effectiveEnv, home, dryRun, syncItems: SYNC_ITEMS }),
    presenceRegistry,
  ];

  return {
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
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
    const icon = r.detected ? '✓' : '○';
    const name = r.harness.padEnd(22, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(86));
  const harnessResults = report.results.filter((r) => r.harness !== 'Crew Presence Registry');
  const updatedCount = harnessResults.filter((r) => r.detected).length;
  lines.push(`  Harnesses updated : ${updatedCount} / ${harnessResults.length} compatible agent harnesses detected`);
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
  syncCursorHarness,
  mergeCursorHooksJson,
  findBinaryOnPath,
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
  syncAntigravity,
  syncAllHarnesses,
  formatSyncReport,
};
