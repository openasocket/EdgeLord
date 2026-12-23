'use strict';
// Dynamic Self-Describing Persona Discovery & Singleton vs. Multi-Peer Ensemble Coexistence (`hooks/ensemble.js`)
// Implements Crew/docs/11 §4.1 & §4.5:
//   - Built-in 13-persona fallback map (headhoncho:10 .. dealmaker:130)
//   - Dynamic drop-in presence discovery from `$CREW_CONFIG_DIR/registry/personas/*.json`
//   - Anti-hijack invariants on load: reject symlinks, > 32768B files, invalid JSON, prototype keys,
//     secrets/URLs/local paths, invalid IDs (!/^[a-z][a-z0-9-]{1,47}$/), reserved IDs, and
//     storeFile !== "." + id + ".json"; clamp non-core/unsigned pipelinePriority < 200 to 200
//   - Deterministic sort across ANY N personas by (pipelinePriority ASC, id ASC)

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  readRegularFileBoundedIfExists,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

const MAX_CLAUDE_SETTINGS_BYTES = 1024 * 1024;

const SUPPORTED_ENSEMBLE_HARNESSES = Object.freeze([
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

const HARNESS_ALIASES = Object.freeze({
  'claude-code': 'claude',
  claudecode: 'claude',
  'openai-codex': 'codex',
  'grok-cli': 'grok',
  agy: 'antigravity',
  'antigravity-cli': 'antigravity',
  'cursor-agent': 'cursor',
  'github-copilot': 'copilot',
  'gemini-cli': 'gemini',
  omp: 'pi',
  'oh-my-pi': 'pi',
  kilo: 'opencode',
  kilocode: 'opencode',
  'crew-app': 'crew',
});

/**
 * Layer 2 (<1 ms) runtime harness detection. Zero filesystem reads, zero child processes.
 * Precedence: CREW_HARNESS explicit override > active harness env vars > null.
 */
function detectHarness(env = process.env) {
  const safe = env || {};
  if (safe.CREW_HARNESS) {
    const raw = String(safe.CREW_HARNESS).trim().toLowerCase().replace(/[_\s]+/g, '-');
    if (raw) return HARNESS_ALIASES[raw] || raw;
  }
  if (safe.CLAUDE_PLUGIN_ROOT || safe.CLAUDECODE || safe.CLAUDE_CODE_ENTRYPOINT) return 'claude';
  if (safe.CODEX_THREAD_ID || safe.CODEX_SANDBOX || safe.CODEX_CI) return 'codex';
  if (safe.GROK_SESSION_ID || safe.GROK_WORKSPACE_ROOT || safe.GROK_HOOK_EVENT) return 'grok';
  if (safe.ANTIGRAVITY_CLI || safe.ANTIGRAVITY_AGENT || safe.AGY_SESSION_ID) return 'antigravity';
  if (safe.CURSOR_PLUGIN_ROOT || safe.CURSOR_TRACE_ID) return 'cursor';
  if (safe.COPILOT_CLI || safe.GITHUB_COPILOT_CLI) return 'copilot';
  if (safe.GEMINI_CLI || safe.GEMINI_EXTENSION_ROOT) return 'gemini';
  if (safe.PI_CODING_AGENT_DIR || safe.OMP_SESSION_ID) return 'pi';
  if (safe.OPENCODE_SESSION_ID || safe.KILO_SESSION_ID) return 'opencode';
  if (safe.CREW_APP || safe.CREW_RUN_ID) return 'crew';
  return null;
}

const CORE_PERSONA_PRIORITIES = Object.freeze({
  headhoncho: 10,
  rainmaker: 20,
  propellerhead: 30,
  neckbeard: 40,
  hipster: 50,
  edgelord: 60,
  infrasmith: 70,
  storyteller: 80,
  cloutchaser: 90,
  userchamp: 100,
  redline: 110,
  measureup: 120,
  dealmaker: 130,
});

const CREW_PIPELINE_ORDER = Object.keys(CORE_PERSONA_PRIORITIES);

const OFFICIAL_CORE_IDS = new Set(CREW_PIPELINE_ORDER);

const CREW_STORE_FILES = Object.freeze(
  CREW_PIPELINE_ORDER.reduce((acc, id) => {
    acc[id] = `.${id}.json`;
    return acc;
  }, {})
);

const MAX_DESCRIPTOR_BYTES = 32768;
const PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const RESERVED_PERSONA_IDS = new Set(['crew', 'ai-audit', 'rainmaker-inbox', 'env', 'git']);

// Built dynamically so zero literal local-home path substrings exist in tracked source files.
const LOCAL_ROOTS_PATTERN = '(?:' + ['Users', 'home', 'private', 'var\\/folders', 'root', 'Volumes'].join('|') + ')';
const DESCRIPTOR_SENSITIVE_RE = new RegExp(
  '(?:' +
    '(?:https?|wss?|ssh|ftp|postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis(?:s)?):\\/\\/\\S+' +
    '|-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----' +
    '|\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b' +
    '|(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})\\b' +
    '|(?:^|[\\s"\'(=:,\\[{])(?<!\\/)\\/{1,3}' + LOCAL_ROOTS_PATTERN + '\\/[^\\s"\'<>),\\]]+' +
    '|(?:^|[\\s"\'(=:,\\[{])~(?:[A-Za-z0-9._-]{1,64})?\\/[^\\s"\'<>),\\]]+' +
    '|\\b[A-Za-z]:(?:\\\\{1,4}|\\/)[^\\s"\'<>),\\]]+' +
    '|(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})+\\b' +
    '|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b' +
  ')',
  'i'
);

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env || process.env;
  const raw = typeof safeEnv.CREW_CONFIG_DIR === 'string' ? safeEnv.CREW_CONFIG_DIR.trim() : '';
  if (raw) return path.resolve(raw);
  return path.join(getHomeDir(safeEnv), '.config', 'crew');
}

function getPersonaRegistryDir(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'registry', 'personas');
}

function safeExists(targetPath) {
  try {
    return Boolean(targetPath) && fs.existsSync(targetPath);
  } catch {
    return false;
  }
}

function safeNonSymlinkExists(targetPath, stopDir = null) {
  if (typeof targetPath !== 'string' || !targetPath.trim()) return false;
  try {
    assertNoAncestorSymlinks(targetPath, 'claude plugin path', stopDir);
    const st = fs.lstatSync(path.resolve(targetPath));
    return !st.isSymbolicLink();
  } catch {
    return false;
  }
}

function readClaudeEnabledPluginsSafe(rootDir, stopDir = null) {
  try {
    const claudeSettingsPath = path.join(rootDir, 'settings.json');
    const rawSettings = readRegularFileBoundedIfExists(
      claudeSettingsPath,
      MAX_CLAUDE_SETTINGS_BYTES,
      'claude settings.json',
      stopDir
    );
    if (rawSettings !== null) {
      const parsed = JSON.parse(rawSettings);
      if (
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed) &&
        parsed.enabledPlugins &&
        typeof parsed.enabledPlugins === 'object' &&
        !Array.isArray(parsed.enabledPlugins)
      ) {
        return parsed.enabledPlugins;
      }
    }
  } catch {
    /* ignore malformed or unsafe settings */
  }
  return null;
}

function safeReadDirLower(dirPath) {
  if (!safeExists(dirPath)) return null;
  try {
    return fs.readdirSync(dirPath).map((entry) => String(entry).toLowerCase());
  } catch {
    return null;
  }
}

const MAX_DESCRIPTOR_WALK_NODES = 4096;
const MAX_REGISTERED_PERSONAS = 256;

function collectDescriptorStrings(value, out = [], depth = 0, seen = new WeakSet(), state = { nodes: 0 }) {
  if (depth > 8 || value === null || value === undefined || state.nodes >= MAX_DESCRIPTOR_WALK_NODES) return out;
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
      if (state.nodes >= MAX_DESCRIPTOR_WALK_NODES) break;
      collectDescriptorStrings(item, out, depth + 1, seen, state);
    }
    return out;
  }
  for (const key of Object.keys(value)) {
    if (state.nodes >= MAX_DESCRIPTOR_WALK_NODES) break;
    out.push(key);
    collectDescriptorStrings(value[key], out, depth + 1, seen, state);
  }
  return out;
}

function hasUnsafeDescriptorText(rawText, parsedObj) {
  if (typeof rawText === 'string' && DESCRIPTOR_SENSITIVE_RE.test(rawText)) return true;
  if (parsedObj) {
    const strings = collectDescriptorStrings(parsedObj);
    for (const s of strings) {
      if (DESCRIPTOR_SENSITIVE_RE.test(s)) return true;
    }
  }
  return false;
}

function comparePersonaEntries(a, b) {
  if (a.pipelinePriority !== b.pipelinePriority) {
    return a.pipelinePriority - b.pipelinePriority;
  }
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Validates and normalizes a §4.5 persona descriptor object, enforcing all anti-hijack invariants.
 * Returns normalized descriptor or null if invalid/rejected.
 */
function validatePersonaDescriptor(rawObj, options = {}) {
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) return null;
  if (
    Object.prototype.hasOwnProperty.call(rawObj, '__proto__') ||
    Object.prototype.hasOwnProperty.call(rawObj, 'constructor') ||
    Object.prototype.hasOwnProperty.call(rawObj, 'prototype')
  ) {
    return null;
  }

  if (rawObj.schemaVersion !== undefined && rawObj.schemaVersion !== 1) return null;

  const id = typeof rawObj.id === 'string' ? rawObj.id.trim() : '';
  if (!PERSONA_ID_RE.test(id) || RESERVED_PERSONA_IDS.has(id)) return null;
  if (options.expectedId && id !== options.expectedId) return null;

  const expectedStoreFile = `.${id}.json`;
  if (typeof rawObj.storeFile !== 'string' || rawObj.storeFile !== expectedStoreFile) return null;
  if (rawObj.storeFile === '.crew.json' || rawObj.storeFile.includes('.ai-audit')) return null;

  if (hasUnsafeDescriptorText(options.rawText || '', rawObj)) return null;

  const kind = typeof rawObj.kind === 'string' && rawObj.kind.trim()
    ? rawObj.kind.trim().toLowerCase()
    : 'domaincraft';
  const isOfficialCore = OFFICIAL_CORE_IDS.has(id) && kind === 'universal';

  let rawPriority = Number(rawObj.pipelinePriority);
  if (!Number.isFinite(rawPriority)) {
    rawPriority = isOfficialCore ? CORE_PERSONA_PRIORITIES[id] : 200;
  } else {
    rawPriority = Math.floor(rawPriority);
  }

  let pipelinePriority = rawPriority;
  let clamped = false;
  if (!isOfficialCore) {
    if (pipelinePriority < 200) {
      pipelinePriority = 200;
      clamped = true;
    }
  } else if (pipelinePriority < CORE_PERSONA_PRIORITIES[id]) {
    pipelinePriority = CORE_PERSONA_PRIORITIES[id];
    clamped = true;
  }

  return {
    schemaVersion: 1,
    id,
    handle: typeof rawObj.handle === 'string' && rawObj.handle.trim() ? rawObj.handle.trim() : id,
    version: typeof rawObj.version === 'string' && rawObj.version.trim() ? rawObj.version.trim() : '0.1.1',
    kind,
    squad: typeof rawObj.squad === 'string' && rawObj.squad.trim() ? rawObj.squad.trim() : 'domain',
    pipelinePriority,
    storeFile: expectedStoreFile,
    wireEnvelope: typeof rawObj.wireEnvelope === 'string' ? rawObj.wireEnvelope.trim() : '',
    alterEgos: Array.isArray(rawObj.alterEgos) ? rawObj.alterEgos : [],
    themePosture: typeof rawObj.themePosture === 'string' ? rawObj.themePosture.trim() : 'dark-only',
    gates: Array.isArray(rawObj.gates) ? rawObj.gates.filter((g) => typeof g === 'string') : [],
    pushbackDomain: typeof rawObj.pushbackDomain === 'string' ? rawObj.pushbackDomain.trim() : '',
    skills: Array.isArray(rawObj.skills) ? rawObj.skills.filter((s) => typeof s === 'string') : [],
    memoryNamespace:
      typeof rawObj.memoryNamespace === 'string' && rawObj.memoryNamespace.trim()
        ? rawObj.memoryNamespace.trim()
        : `memory/agents/${id}`,
    enclaveAware: Boolean(rawObj.enclaveAware),
    installerScript:
      typeof rawObj.installerScript === 'string' ? rawObj.installerScript.trim() : 'scripts/install-all.js',
    clamped,
    registered: Boolean(options.registered),
  };
}

/**
 * Loads all valid §4.5 persona descriptors from `$CREW_CONFIG_DIR/registry/personas/*.json`.
 * Strictly enforces anti-hijack invariants: rejects symlinks, > 32768B files, invalid JSON,
 * invalid IDs, mismatched filenames, invalid storeFile, and clamps non-core priorities < 200 to 200.
 */
function loadRegisteredPersonas(env = process.env) {
  const registryDir = getPersonaRegistryDir(env);
  const loaded = new Map();

  let dirStat;
  try {
    dirStat = fs.lstatSync(registryDir);
  } catch {
    return loaded;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return loaded;

  let entries;
  try {
    entries = fs.readdirSync(registryDir).sort();
  } catch {
    return loaded;
  }

  for (const fileName of entries.slice(0, MAX_REGISTERED_PERSONAS)) {
    if (!fileName.endsWith('.json')) continue;
    const expectedId = fileName.slice(0, -'.json'.length);
    if (!PERSONA_ID_RE.test(expectedId) || RESERVED_PERSONA_IDS.has(expectedId)) continue;

    const fullPath = path.join(registryDir, fileName);
    let rawText;
    try {
      rawText = readRegularFileBoundedIfExists(fullPath, MAX_DESCRIPTOR_BYTES, 'persona descriptor', registryDir);
    } catch {
      continue;
    }
    if (!rawText || Buffer.byteLength(rawText, 'utf8') <= 0 || Buffer.byteLength(rawText, 'utf8') > MAX_DESCRIPTOR_BYTES) continue;

    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      continue;
    }

    const valid = validatePersonaDescriptor(parsed, {
      expectedId,
      rawText,
      registered: true,
    });
    if (valid) {
      loaded.set(valid.id, valid);
    }
  }

  return loaded;
}

/**
 * Returns the merged, deterministically sorted catalog of all known personas:
 * built-in 13-persona fallback map merged with validated drop-in `$CREW_CONFIG_DIR/registry/personas/*.json`.
 */
function getAllKnownPersonas(env = process.env) {
  const catalog = new Map();
  for (const id of CREW_PIPELINE_ORDER) {
    catalog.set(id, {
      schemaVersion: 1,
      id,
      handle: id,
      version: '0.1.1',
      kind: 'universal',
      squad: id === 'headhoncho' ? 'governance' : 'universal',
      pipelinePriority: CORE_PERSONA_PRIORITIES[id],
      storeFile: CREW_STORE_FILES[id],
      clamped: false,
      registered: false,
    });
  }

  const registered = loadRegisteredPersonas(env);
  for (const [id, descriptor] of registered.entries()) {
    catalog.set(id, descriptor);
  }

  return Array.from(catalog.values()).sort(comparePersonaEntries);
}

function getDynamicPipelineOrder(env = process.env) {
  return getAllKnownPersonas(env).map((p) => p.id);
}

function getDynamicStoreFiles(env = process.env) {
  const out = {};
  for (const p of getAllKnownPersonas(env)) {
    out[p.id] = p.storeFile;
  }
  return out;
}

function detectCrewEnsemble(selfId = 'edgelord', cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const normalizedSelf = String(selfId || '').toLowerCase().trim();
  const knownPersonas = getAllKnownPersonas(safeEnv);
  const catalogById = new Map(knownPersonas.map((p) => [p.id, p]));
  const peerOrder = knownPersonas.map((p) => p.id);

  if (
    safeEnv.CREW_SOLO_PERSONA &&
    String(safeEnv.CREW_SOLO_PERSONA).toLowerCase().trim() === normalizedSelf
  ) {
    const selfEntry = catalogById.get(normalizedSelf);
    return {
      selfId: normalizedSelf,
      installedPeers: normalizedSelf ? [normalizedSelf] : [],
      peerOrder: normalizedSelf ? [normalizedSelf] : [],
      peers: selfEntry ? [selfEntry] : [],
      isEnsemble: false,
      isEnsembleLeader: true,
      leaderId: normalizedSelf,
    };
  }

  const home = getHomeDir(safeEnv);
  const resolvedHome = path.resolve(home);
  const xdgConfig = safeEnv.XDG_CONFIG_HOME || path.join(home, '.config');
  const rawClaudeConfigDir =
    typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' ? safeEnv.CLAUDE_CONFIG_DIR.trim() : '';
  const defaultClaudeRoot = path.resolve(path.join(home, '.claude'));
  const claudeRoot = rawClaudeConfigDir ? path.resolve(rawClaudeConfigDir) : defaultClaudeRoot;
  const claudeStopDir =
    claudeRoot === resolvedHome || claudeRoot.startsWith(`${resolvedHome}${path.sep}`)
      ? resolvedHome
      : null;
  const claudeFallbackRoot = claudeRoot !== defaultClaudeRoot ? defaultClaudeRoot : null;
  const codexRoot = safeEnv.CODEX_HOME || path.join(home, '.codex');
  const copilotRoot = safeEnv.COPILOT_HOME || path.join(home, '.copilot');
  const grokRoot = path.join(home, '.grok');
  const grokInstalledDir = path.join(grokRoot, 'installed-plugins');
  const agyPluginsDir = path.join(home, '.gemini', 'config', 'plugins');
  const geminiExtDir = path.join(home, '.gemini', 'extensions');
  const cursorBase = (safeEnv && safeEnv.CURSOR_CONFIG_DIR)
    ? path.resolve(String(safeEnv.CURSOR_CONFIG_DIR))
    : path.join(home, '.cursor');
  const piExtDirs = [
    path.join(home, '.pi', 'agent', 'extensions'),
    path.join(home, '.omp', 'agent', 'extensions'),
    path.join(home, '.omp', 'extensions'),
  ];
  const openCodeDirs = Array.from(
    new Set([
      path.join(xdgConfig, 'opencode', 'plugins'),
      path.join(home, '.config', 'opencode', 'plugins'),
    ])
  );

  // Layer 2 (<1 ms) harness scoping: when running inside a known harness, scan ONLY that
  // harness's config/plugin dir (+ drop-in registry & current workspace stores) instead of stat'ing all harnesses.
  // If CREW_HARNESS is not explicitly forced and the ambient harness root doesn't exist in this HOME, fall back.
  const activeHarness = detectHarness(safeEnv);
  const explicitOverride = Boolean(safeEnv && safeEnv.CREW_HARNESS && String(safeEnv.CREW_HARNESS).trim());
  const harnessRootFor = {
    claude: claudeRoot,
    codex: codexRoot,
    copilot: copilotRoot,
    grok: grokRoot,
    antigravity: agyPluginsDir,
    gemini: geminiExtDir,
    cursor: cursorBase,
  };
  const harnessRootExists = (h) => {
    if (h === 'pi') return safeExists(path.join(home, '.pi')) || safeExists(path.join(home, '.omp'));
    if (h === 'opencode') return openCodeDirs.some((d) => safeExists(d));
    if (h === 'claude') {
      return (
        safeNonSymlinkExists(claudeRoot, claudeStopDir) ||
        Boolean(claudeFallbackRoot && safeNonSymlinkExists(claudeFallbackRoot, resolvedHome))
      );
    }
    return Boolean(harnessRootFor[h] && safeExists(harnessRootFor[h]));
  };
  const scopedHarness =
    activeHarness &&
    SUPPORTED_ENSEMBLE_HARNESSES.includes(activeHarness) &&
    (explicitOverride || harnessRootExists(activeHarness))
      ? activeHarness
      : null;
  const shouldScan = (h) => !scopedHarness || scopedHarness === h;

  const detected = new Set();
  const detectedHarnesses = new Set();
  if (catalogById.has(normalizedSelf)) {
    detected.add(normalizedSelf);
  }

  let claudeEnabled = null;
  let claudeFallbackEnabled = null;
  if (shouldScan('claude')) {
    claudeEnabled = readClaudeEnabledPluginsSafe(claudeRoot, claudeStopDir);
    if (claudeFallbackRoot) {
      claudeFallbackEnabled = readClaudeEnabledPluginsSafe(claudeFallbackRoot, resolvedHome);
    }
  }

  const grokEntries = shouldScan('grok') ? safeReadDirLower(grokInstalledDir) : null;
  const copilotInstalledEntries = shouldScan('copilot') ? safeReadDirLower(path.join(copilotRoot, 'installed-plugins')) : null;
  const copilotPluginsEntries = shouldScan('copilot') ? safeReadDirLower(path.join(copilotRoot, 'plugins')) : null;

  for (const meta of knownPersonas) {
    const id = meta.id;

    // 0. Drop-in Presence Registry ($CREW_CONFIG_DIR/registry/personas/<id>.json)
    if (meta.registered) {
      detected.add(id);
      continue;
    }

    // 1. Claude Code (active CLAUDE_CONFIG_DIR first, safe read-only fallback to ~/.claude)
    if (shouldScan('claude')) {
      if (claudeEnabled && claudeEnabled[`${id}@${id}`] === true) {
        detected.add(id);
        detectedHarnesses.add('claude');
        continue;
      }
      const claudeExplicitlyDisabled = Boolean(
        claudeEnabled && claudeEnabled[`${id}@${id}`] === false
      );
      if (
        !claudeExplicitlyDisabled &&
        (safeNonSymlinkExists(path.join(claudeRoot, 'plugins', 'marketplaces', id), claudeStopDir) ||
          safeNonSymlinkExists(path.join(claudeRoot, 'plugins', 'cache', id), claudeStopDir))
      ) {
        detected.add(id);
        detectedHarnesses.add('claude');
        continue;
      }
      if (!claudeExplicitlyDisabled && claudeFallbackRoot) {
        if (claudeFallbackEnabled && claudeFallbackEnabled[`${id}@${id}`] === true) {
          detected.add(id);
          detectedHarnesses.add('claude');
          continue;
        }
        const fallbackDisabled = Boolean(
          claudeFallbackEnabled && claudeFallbackEnabled[`${id}@${id}`] === false
        );
        if (
          !fallbackDisabled &&
          (safeNonSymlinkExists(path.join(claudeFallbackRoot, 'plugins', 'marketplaces', id), resolvedHome) ||
            safeNonSymlinkExists(path.join(claudeFallbackRoot, 'plugins', 'cache', id), resolvedHome))
        ) {
          detected.add(id);
          detectedHarnesses.add('claude');
          continue;
        }
      }
    }

    // 2. OpenAI Codex (.codex)
    if (
      shouldScan('codex') &&
      (safeExists(path.join(codexRoot, 'plugins', 'cache', id)) ||
        safeExists(path.join(codexRoot, 'plugins', id)))
    ) {
      detected.add(id);
      detectedHarnesses.add('codex');
      continue;
    }

    // 3. GitHub Copilot CLI (.copilot)
    if (
      shouldScan('copilot') &&
      (safeExists(path.join(copilotRoot, 'plugins', id)) ||
        safeExists(path.join(copilotRoot, 'installed-plugins', id)) ||
        safeExists(path.join(copilotRoot, 'plugins', 'cache', id)) ||
        safeExists(path.join(copilotRoot, 'marketplace-cache', id)) ||
        (copilotInstalledEntries &&
          copilotInstalledEntries.some((e) => e === id || e.startsWith(`${id}@`))) ||
        (copilotPluginsEntries &&
          copilotPluginsEntries.some((e) => e === id || e.startsWith(`${id}@`))))
    ) {
      detected.add(id);
      detectedHarnesses.add('copilot');
      continue;
    }

    // 4. Grok CLI (.grok/installed-plugins)
    if (
      shouldScan('grok') &&
      (safeExists(path.join(grokRoot, 'plugins', id)) ||
        (grokEntries && grokEntries.some((e) => e === id || e.startsWith(`${id}-`))))
    ) {
      detected.add(id);
      detectedHarnesses.add('grok');
      continue;
    }

    // 5. Antigravity CLI (.gemini/config/plugins)
    if (shouldScan('antigravity') && safeExists(path.join(agyPluginsDir, id))) {
      detected.add(id);
      detectedHarnesses.add('antigravity');
      continue;
    }

    // 6. Gemini CLI (.gemini/extensions)
    if (shouldScan('gemini') && safeExists(path.join(geminiExtDir, id))) {
      detected.add(id);
      detectedHarnesses.add('gemini');
      continue;
    }

    // 7. Pi / Oh My Pi (.pi/agent/extensions & .omp)
    if (shouldScan('pi')) {
      let foundPi = false;
      for (const dir of piExtDirs) {
        if (
          safeExists(path.join(dir, id)) ||
          safeExists(path.join(dir, `${id}.js`)) ||
          safeExists(path.join(dir, `${id}.mjs`))
        ) {
          foundPi = true;
          break;
        }
      }
      if (foundPi) {
        detected.add(id);
        detectedHarnesses.add('pi');
        continue;
      }
    }

    // 8. OpenCode / Kilo Code ($XDG_CONFIG_HOME/opencode/plugins & ~/.config/opencode/plugins)
    if (shouldScan('opencode')) {
      let foundOpenCode = false;
      for (const dir of openCodeDirs) {
        if (
          safeExists(path.join(dir, `${id}.mjs`)) ||
          safeExists(path.join(dir, `${id}.js`)) ||
          safeExists(path.join(dir, id))
        ) {
          foundOpenCode = true;
          break;
        }
      }
      if (foundOpenCode) {
        detected.add(id);
        detectedHarnesses.add('opencode');
        continue;
      }
    }

    // Cursor IDE / CLI (.cursor/plugins/<id> & .cursor/skills/<id>)
    if (
      shouldScan('cursor') &&
      (safeExists(path.join(cursorBase, 'plugins', id)) ||
        safeExists(path.join(cursorBase, 'skills', id)))
    ) {
      detected.add(id);
      detectedHarnesses.add('cursor');
      continue;
    }

    // 9. Repo-local single-owner store (.{id}.json)
    if (cwd && safeExists(path.join(cwd, meta.storeFile))) {
      detected.add(id);
    }
  }

  const activeDescriptors = knownPersonas
    .filter((p) => detected.has(p.id))
    .sort(comparePersonaEntries);
  const installedPeers = activeDescriptors.map((p) => p.id);
  const leaderId = installedPeers[0] || normalizedSelf;
  const isEnsemble = installedPeers.length >= 2;
  const isEnsembleLeader = leaderId === normalizedSelf;

  return {
    selfId: normalizedSelf,
    installedPeers,
    detectedHarnesses: SUPPORTED_ENSEMBLE_HARNESSES.filter((h) => detectedHarnesses.has(h)),
    activeHarness: scopedHarness,
    peerOrder,
    peers: activeDescriptors,
    isEnsemble,
    isEnsembleLeader,
    leaderId,
  };
}

function formatEnsembleRules(rawRulesText, ensembleInfo) {
  const text = String(rawRulesText || '');
  if (!ensembleInfo || !ensembleInfo.isEnsemble) {
    return text;
  }

  const adapted = text.replace(
    /End every reply with ([^.\n]+)\./i,
    'When acting as the lead specialist for this domain (or when invoked directly via its slash command / subagent), end your reply with $1.'
  );

  if (ensembleInfo.isEnsembleLeader) {
    const installed = Array.isArray(ensembleInfo.installedPeers) ? ensembleInfo.installedPeers : [];
    const peers = installed.join(' -> ');
    const gates = [];
    if (installed.includes('hipster')) {
      gates.push(
        '- Live-Glass UI Gate (Hipster): Whenever UI/web/HTML/CSS/frontend files are created or modified, you MUST run live browser verification (via chrome-devtools MCP or `hipster-verifier` subagent / `node hooks/glass.js`) auditing desktop 1440x900 + mobile 390x844 across every tab/view, recursive alpha-composited WCAG AA contrast (`out = fg * alpha + bg * (1 - alpha)`), and zero unintended visible overlays/modals BEFORE finishing (cap <= 3 remediation loops).'
      );
    }
    if (installed.includes('edgelord')) {
      gates.push(
        '- Red-Team & DLP Gate (EdgeLord): Whenever source files are created or modified, you MUST invoke `edgelord-redteam` (or run static source DLP scanning across comments/fixtures for Luhn PANs, real-format SSNs, raw API keys, and non-empty `.innerHTML =` sinks, plus boundary/IDOR/injection attacks) BEFORE finishing (cap <= 3 remediation loops).'
      );
    }
    const gateBlock = gates.length > 0 ? `\nMandatory Pre-Completion Specialist Gates (do NOT leave peer plugins passive):\n${gates.join('\n')}\n` : '';
    const header =
      `[Crew Universe Ensemble Active: ${peers}]\n` +
      'Multiple Crew Universe personas are active in unison on this harness. Route each task to its owning domain specialist and apply each active persona\'s 3 Gates without stacking competing footers (Governance: HeadHoncho; Build: RainMaker, PropellerHead, NeckBeard, Hipster, EdgeLord; Ship & Run: InfraSmith, UserChamp, RedLine; Growth: StoryTeller, CloutChaser, MeasureUp, DealMaker; plus active DomainCraft specialists). Emit only the 3-line footer of the persona owning the primary task domain.\n' +
      gateBlock + '\n';
    return header + adapted;
  }

  return adapted;
}


// --- Lazy / Intelligent Persona Loading & Subagent Scoping ---
const UTILITY_SUBAGENT_TYPES = new Set([
  "explore",
  "plan",
  "claude-code-guide",
  "statusline-setup",
  "research",
  "image-generator",
  "compaction",
  "summarizer",
]);

const PERSONA_INTENT_PATTERNS = Object.freeze({
  rainmaker: /\b(rainmaker|value\s*val|valentino|valentina|scope|cutline|mvp|prioriti[sz]|backlog|roi|market|competitor|pricing|moneti[sz]|triage|north\s*star|worth\s+building|should\s+we\s+build)\b/i,
  propellerhead: /\b(propellerhead|decomp|danny|dani|post[\s-]?mortem|pre[\s-]?mortem|root[\s-]?cause|5[\s-]?whys|fault[\s-]?tree|bug|crash|outage|failing\s+test|stack\s*trace|architect|decompos|slice|dag|invariant|migration|plan)\b/i,
  neckbeard: /\b(neckbeard|larry|lari|implement|refactor|endpoint|api|database|sql|sqlite|postgres|auth|jwt|session|token|security|boundary|scale|perf|latency|cache|concurrency|race|fix|build|code|function|module|rust|typescript|python|backend|server|cli)\b/i,
  hipster: /\b(hipster|sammy|samuel|samantha|ui|ux|dx|css|html|layout|design|page|landing|website|frontend|react|component|drawer|modal|theme|brand|color|contrast|a11y|accessibility|mobile|viewport|responsive|pptx|deck|slide|docx|pdf|polish|slop|live[\s-]?glass)\b/i,
  edgelord: /\b(edgelord|ruckus|ronnie|ronica|red[\s-]?team|fuzz|chaos|pentest|exploit|idor|ssrf|xss|sqli|injection|traversal|symlink|bypass|hostile|adversarial|stress[\s-]?test|load[\s-]?test|toctou|double[\s-]?submit|audit|vulnerab|breach)\b/i,
});

const PERSONA_ROSTER_LINES = Object.freeze({
  headhoncho: "- HeadHoncho (/headhoncho): Executive governance, vision & escalation policy",
  rainmaker: "- RainMaker (/rainmaker): Product scope, ValueScore backlog, ROI & 80% cutline",
  propellerhead: "- PropellerHead (/propellerhead): Feature DAG slicing, pre-mortem & post-mortem root-cause",
  neckbeard: "- NeckBeard (/neckbeard): Minimal boundary-safe code, load/scale & security invariants",
  hipster: "- Hipster (/hipster): 5s UX/DX hierarchy, brand systems, anti-slop & live-glass verification",
  edgelord: "- EdgeLord (/edgelord): Adversarial red-team, hostile fuzzing, concurrency chaos & DLP",
  infrasmith: "- InfraSmith (/infrasmith): CI/CD, IaC, containers, rollback & production operations",
  storyteller: "- StoryTeller (/storyteller): Product narrative, launch copy & release notes",
  cloutchaser: "- CloutChaser (/cloutchaser): Distribution, SEO & growth loops",
  userchamp: "- UserChamp (/userchamp): Customer empathy, support triage & onboarding",
  redline: "- RedLine (/redline): Legal, privacy, licensing & compliance review",
  measureup: "- MeasureUp (/measureup): Analytics, telemetry funnels & experiment rigor",
  dealmaker: "- DealMaker (/dealmaker): Pricing, packaging & enterprise commercial readiness",
});

function isEagerMode(env = process.env) {
  const safe = env || process.env;
  const v = String(safe.CREW_EAGER_LOAD || "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

function shouldDeferSessionStart(ensembleInfo, env = process.env) {
  return Boolean(ensembleInfo && ensembleInfo.isEnsemble && !isEagerMode(env));
}

function formatEnsembleRosterIndex(ensembleInfo) {
  if (!ensembleInfo || !ensembleInfo.isEnsemble || !ensembleInfo.isEnsembleLeader) return "";
  const installed = Array.isArray(ensembleInfo.installedPeers) ? ensembleInfo.installedPeers : [];
  const peers = installed.join(" -> ");
  const lines = installed.map((id) => PERSONA_ROSTER_LINES[id] || `- ${id} (/${id}): Domain specialist`);
  const gates = [];
  if (installed.includes("hipster")) {
    gates.push("- Live-Glass UI Gate (Hipster): Verify created/modified UI/web/HTML/CSS files via live browser DOM/contrast/mobile checks before finishing (cap <= 3 loops).");
  }
  if (installed.includes("edgelord")) {
    gates.push("- Red-Team & DLP Gate (EdgeLord): Audit created/modified source files for secrets/PII, innerHTML sinks, and trust-boundary attacks before finishing (cap <= 3 loops).");
  }
  const gateBlock = gates.length > 0 ? `\nMandatory Pre-Completion Specialist Gates:\n${gates.join("\n")}\n` : "";
  return (
    `[Crew Universe Ensemble Active: ${peers}]\n` +
    "Lazy persona loading active (only relevant personas hydrate on demand; set CREW_EAGER_LOAD=1 to load all upfront). Deterministic PreToolUse safety guards remain active at 0 token cost. Governance: HeadHoncho; Build: RainMaker, PropellerHead, NeckBeard, Hipster, EdgeLord; Ship & Run: InfraSmith, UserChamp, RedLine; Growth: StoryTeller, CloutChaser, MeasureUp, DealMaker. Emit only the 3-line footer of the persona owning the primary task domain.\n" +
    `Installed Specialists:\n${lines.join("\n")}\n` +
    gateBlock
  ).trim();
}

function matchesPersonaIntent(personaId, prompt) {
  const id = String(personaId || "").trim().toLowerCase();
  const text = String(prompt || "").trim();
  if (!id || !text) return false;
  const re = PERSONA_INTENT_PATTERNS[id];
  if (re && re.test(text)) return true;
  return new RegExp(`\\b${id.replace(/[.*+?^$()|[\]\\]/g, "\\$&")}\\b`, "i").test(text);
}

function safeSessionKey(sessionId) {
  const raw = String(sessionId || "default").replace(/[^A-Za-z0-9_.-]/g, "_").slice(0, 80);
  return raw || "default";
}

function hydrationMarkerPath(stateDirPath, personaId, sessionId) {
  return path.join(stateDirPath, `${safeSessionKey(sessionId)}.${String(personaId || "crew").toLowerCase()}.hydrated`);
}

function isPersonaHydrated(personaId, sessionId, stateDirPath) {
  if (!stateDirPath) return false;
  try {
    return fs.existsSync(hydrationMarkerPath(stateDirPath, personaId, sessionId));
  } catch {
    return false;
  }
}

function markPersonaHydrated(personaId, sessionId, stateDirPath) {
  if (!stateDirPath) return;
  try {
    const resolvedDir = path.resolve(stateDirPath);
    assertNoAncestorSymlinks(resolvedDir, 'hydration state dir');
    fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
    writeAtomicNoFollow(hydrationMarkerPath(resolvedDir, personaId, sessionId), '1', 'hydration marker', 0o600);
  } catch { /* best-effort */ }
}

function clearPersonaHydrated(personaId, sessionId, stateDirPath) {
  if (!stateDirPath) return;
  try {
    const p = hydrationMarkerPath(stateDirPath, personaId, sessionId);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  } catch { /* best-effort */ }
}

function extractSubagentType(input) {
  if (!input || typeof input !== "object") return "";
  const raw = input.agent_type || input.subagent_type || input.agent_name || input.agent || "";
  return String(raw).trim().toLowerCase();
}

function decideSubagentInjection(personaId, input, ensembleInfo, env = process.env) {
  const selfId = String(personaId || "").trim().toLowerCase();
  const agentType = extractSubagentType(input);
  if (agentType) {
    if (UTILITY_SUBAGENT_TYPES.has(agentType)) return "skip";
    const baseName = agentType.includes(":") ? agentType.split(":").pop() : agentType;
    if (
      baseName === selfId ||
      baseName.startsWith(`${selfId}-`) ||
      agentType.startsWith(`${selfId}:`)
    ) {
      return "full";
    }
    const knownPeers = new Set([
      ...Object.keys(PERSONA_ROSTER_LINES),
      ...((ensembleInfo && Array.isArray(ensembleInfo.installedPeers)) ? ensembleInfo.installedPeers : []),
    ]);
    for (const peer of knownPeers) {
      if (peer !== selfId && (baseName === peer || baseName.startsWith(`${peer}-`) || agentType.startsWith(`${peer}:`))) {
        return "skip";
      }
    }
    if (!ensembleInfo || !ensembleInfo.isEnsemble || isEagerMode(env)) return "full";
    return ensembleInfo.isEnsembleLeader ? "roster" : "skip";
  }
  if (!ensembleInfo || !ensembleInfo.isEnsemble || isEagerMode(env)) return "full";
  return ensembleInfo.isEnsembleLeader ? "roster" : "skip";
}

module.exports = {
  SUPPORTED_ENSEMBLE_HARNESSES,
  detectHarness,
  CORE_PERSONA_PRIORITIES,
  OFFICIAL_CORE_IDS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  MAX_DESCRIPTOR_BYTES,
  PERSONA_ID_RE,
  RESERVED_PERSONA_IDS,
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
  isEagerMode,
  shouldDeferSessionStart,
  formatEnsembleRosterIndex,
  matchesPersonaIntent,
  isPersonaHydrated,
  markPersonaHydrated,
  clearPersonaHydrated,
  extractSubagentType,
  decideSubagentInjection,
};
