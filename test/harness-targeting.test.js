'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const INSTALLER_SCRIPT = path.join(ROOT, 'scripts', 'install-all.js');
const {
  SUPPORTED_HARNESS_IDS,
  HARNESS_DISPLAY_LABELS,
  parseHarnessSelection,
  normalizeSelectedHarnesses,
  parseCliArgs,
  formatHelpText,
  registerPersonaPresence,
  syncAllHarnesses,
  formatSyncReport,
} = require('../scripts/install-all');

const CANONICAL_9_HARNESSES = [
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
];

const RUST_DESCRIPTOR_KEYS = [
  'schemaVersion',
  'id',
  'handle',
  'version',
  'kind',
  'squad',
  'pipelinePriority',
  'storeFile',
  'wireEnvelope',
  'alterEgos',
  'themePosture',
  'gates',
  'pushbackDomain',
  'skills',
  'memoryNamespace',
  'enclaveAware',
  'installerScript',
].sort();

function makeTmpDir(prefix = 'edgelord-harness-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function snapshotTree(dir) {
  if (!fs.existsSync(dir)) return null;
  const entries = {};
  const walk = (curr, relPrefix) => {
    for (const ent of fs.readdirSync(curr, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(curr, ent.name);
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        entries[rel] = '<dir>';
        walk(full, rel);
      } else {
        entries[rel] = fs.readFileSync(full, 'utf8');
      }
    }
  };
  walk(dir, '');
  return entries;
}

function seedAllHarnesses(fakeHome) {
  const dirs = {
    claude: path.join(fakeHome, '.claude'),
    codex: path.join(fakeHome, '.codex'),
    copilot: path.join(fakeHome, '.copilot'),
    grok: path.join(fakeHome, '.grok'),
    antigravity: path.join(fakeHome, '.gemini', 'config', 'plugins'),
    gemini: path.join(fakeHome, '.gemini', 'extensions'),
    pi: path.join(fakeHome, '.pi', 'agent', 'extensions'),
    opencode: path.join(fakeHome, '.config', 'opencode'),
    cursor: path.join(fakeHome, '.cursor'),
  };

  for (const dir of Object.values(dirs)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.mkdirSync(path.join(dirs.claude, 'plugins'), { recursive: true });
  fs.writeFileSync(path.join(dirs.claude, 'settings.json'), JSON.stringify({ enabledPlugins: {} }, null, 2) + '\n');
  fs.writeFileSync(path.join(dirs.codex, 'config.toml'), '[marketplaces.existing]\nsource_type = "git"\n');
  fs.writeFileSync(path.join(dirs.copilot, 'sentinel.txt'), 'copilot-untouched\n');
  fs.mkdirSync(path.join(dirs.grok, 'installed-plugins'), { recursive: true });
  fs.writeFileSync(path.join(dirs.grok, 'config.toml'), '[plugins]\nenabled = ["neckbeard"]\n');
  fs.writeFileSync(path.join(fakeHome, '.gemini', 'GEMINI.md'), '# User Gemini Rules\n');
  fs.writeFileSync(path.join(dirs.pi, 'sentinel.txt'), 'pi-untouched\n');
  fs.writeFileSync(path.join(dirs.opencode, 'sentinel.txt'), 'opencode-untouched\n');
  fs.writeFileSync(path.join(dirs.cursor, 'hooks.json'), JSON.stringify({ version: 1, hooks: {} }, null, 2) + '\n');

  return dirs;
}

test('crew-persona.json declares installerTargets with all 9 canonical Crew harnesses', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.deepStrictEqual(manifest.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: CANONICAL_9_HARNESSES,
  });

  // Display labels exist for every canonical harness (never undefined)
  for (const id of CANONICAL_9_HARNESSES) {
    assert.ok(SUPPORTED_HARNESS_IDS.includes(id), `SUPPORTED_HARNESS_IDS missing ${id}`);
    assert.ok(
      typeof HARNESS_DISPLAY_LABELS[id] === 'string' && HARNESS_DISPLAY_LABELS[id].trim().length > 0,
      `HARNESS_DISPLAY_LABELS missing non-empty label for ${id}`
    );
    assert.strictEqual(HARNESS_DISPLAY_LABELS[id].includes('undefined'), false);
  }
});

test('install-all.js parses --harness/--harnesses CSV & repeatable flags, documents --help, and fails closed on invalid/empty values', () => {
  assert.strictEqual(parseCliArgs([]).harnesses, undefined);
  assert.deepStrictEqual(parseCliArgs(['--harness', 'claude']).harnesses, ['claude']);
  assert.deepStrictEqual(parseCliArgs(['--harness=claude,codex']).harnesses, ['claude', 'codex']);
  assert.deepStrictEqual(parseCliArgs(['--harnesses', 'copilot,grok']).harnesses, ['copilot', 'grok']);
  assert.deepStrictEqual(parseCliArgs(['--harnesses=antigravity,gemini,pi,opencode,cursor']).harnesses, [
    'antigravity',
    'gemini',
    'pi',
    'opencode',
    'cursor',
  ]);
  assert.deepStrictEqual(
    parseCliArgs(['--harness', 'claude', '--harness=codex,claude', '--harnesses', 'cursor']).harnesses,
    ['claude', 'codex', 'cursor']
  );

  // Help text documents --harness <id[,id...]>
  const help = formatHelpText();
  assert.ok(help.includes('--harness <id[,id...]>'), '--help must document --harness <id[,id...]>');
  for (const id of CANONICAL_9_HARNESSES) {
    assert.ok(help.includes(id), `--help must list allowed harness ${id}`);
  }

  // Hostile / invalid / empty vectors fail closed in parseCliArgs, parseHarnessSelection, and normalizeSelectedHarnesses
  const badArgSets = [
    ['--harness'],
    ['--harnesses'],
    ['--harness', '--dry-run'],
    ['--harnesses', '--json'],
    ['--harness='],
    ['--harnesses='],
    ['--harness', ''],
    ['--harness', '   '],
    ['--harness', 'bogus'],
    ['--harness=bogus'],
    ['--harnesses=bogus'],
    ['--harness', 'claude,bogus'],
    ['--harness', 'claude,'],
    ['--harness', ',claude'],
    ['--harness', 'claude,,codex'],
    ['--harness', '__proto__'],
    ['--harness', 'constructor'],
    ['--harness', '../claude'],
    ['--harness', 'claude;id'],
  ];
  for (const bad of badArgSets) {
    assert.throws(() => parseCliArgs(bad), /Invalid --harness|Unknown harness/);
  }
  assert.throws(() => parseHarnessSelection(null), /Invalid --harness/);
  assert.throws(() => normalizeSelectedHarnesses([]), /Invalid --harness/);
  assert.throws(() => normalizeSelectedHarnesses(['bogus']), /Unknown harness/);

  // Real CLI subprocess exits 1 with clear error on --harness bogus and --harness=
  for (const badCliArgs of [['--harness', 'bogus'], ['--harness=bogus'], ['--harnesses='], ['--harness']]) {
    const res = spawnSync(process.execPath, [INSTALLER_SCRIPT, ...badCliArgs, '--no-pull', '--dry-run'], {
      encoding: 'utf8',
      timeout: 10000,
    });
    assert.strictEqual(res.status, 1, `expected exit 1 for ${badCliArgs.join(' ')}`);
    assert.match(res.stderr, /Invalid --harness|Unknown harness/);
  }
});

test('install-all.js --harness claude (isolated HOME) targets ONLY claude, leaves unselected harnesses untouched, and strips installerTargets from drop-in registry', () => {
  const tmp = makeTmpDir('edgelord-only-claude-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew-config');
    const dirs = seedAllHarnesses(fakeHome);

    // Snapshot every unselected harness directory + ~/.gemini/GEMINI.md before running installer
    const before = {
      codex: snapshotTree(dirs.codex),
      copilot: snapshotTree(dirs.copilot),
      grok: snapshotTree(dirs.grok),
      geminiRoot: snapshotTree(path.join(fakeHome, '.gemini')),
      pi: snapshotTree(path.join(fakeHome, '.pi')),
      opencode: snapshotTree(dirs.opencode),
      cursor: snapshotTree(dirs.cursor),
    };

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    const cliRes = spawnSync(
      process.execPath,
      [INSTALLER_SCRIPT, '--harness', 'claude', '--no-pull', '--json'],
      { env, encoding: 'utf8', timeout: 30000 }
    );
    assert.strictEqual(cliRes.status, 0, `expected exit 0, got ${cliRes.status}: ${cliRes.stderr}`);
    const report = JSON.parse(cliRes.stdout);

    assert.deepStrictEqual(report.selectedHarnesses, ['claude']);
    const claudeResult = report.results.find((r) => r.id === 'claude');
    assert.ok(claudeResult && claudeResult.detected, 'claude should be detected and synced');
    for (const otherId of ['codex', 'copilot', 'grok', 'antigravity', 'gemini', 'pi', 'opencode', 'cursor']) {
      const other = report.results.find((r) => r.id === otherId);
      assert.ok(other, `report missing result for ${otherId}`);
      assert.strictEqual(other.detected, false, `unselected ${otherId} must not be marked detected`);
      assert.strictEqual(other.skipped, true, `unselected ${otherId} must be marked skipped`);
      assert.strictEqual(other.action, 'skipped (not selected)');
      assert.strictEqual(other.harness, HARNESS_DISPLAY_LABELS[otherId]);
    }

    // Human-readable output must never contain "undefined"
    const formatted = formatSyncReport(report);
    assert.strictEqual(formatted.includes('undefined'), false, `report must never print undefined:\n${formatted}`);
    assert.ok(formatted.includes('Cursor'), 'formatted report must label Cursor properly');

    // Claude WAS synced
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(dirs.claude, 'settings.json'), 'utf8'));
    assert.strictEqual(claudeSettings.enabledPlugins['edgelord@edgelord'], true);
    assert.strictEqual(
      fs.existsSync(path.join(dirs.claude, 'plugins', 'marketplaces', 'edgelord', 'crew-persona.json')),
      true
    );

    // Every unselected harness directory is byte-for-byte untouched
    assert.deepStrictEqual(snapshotTree(dirs.codex), before.codex, '.codex must be untouched');
    assert.deepStrictEqual(snapshotTree(dirs.copilot), before.copilot, '.copilot must be untouched');
    assert.deepStrictEqual(snapshotTree(dirs.grok), before.grok, '.grok must be untouched');
    assert.deepStrictEqual(snapshotTree(path.join(fakeHome, '.gemini')), before.geminiRoot, '.gemini must be untouched');
    assert.deepStrictEqual(snapshotTree(path.join(fakeHome, '.pi')), before.pi, '.pi must be untouched');
    assert.deepStrictEqual(snapshotTree(dirs.opencode), before.opencode, '.config/opencode must be untouched');
    assert.deepStrictEqual(snapshotTree(dirs.cursor), before.cursor, '.cursor must be untouched');

    // Drop-in descriptor strips installerTargets for Rust #[serde(deny_unknown_fields)] compatibility
    const dropInPath = path.join(crewDir, 'registry', 'personas', 'edgelord.json');
    assert.strictEqual(fs.existsSync(dropInPath), true);
    const dropIn = JSON.parse(fs.readFileSync(dropInPath, 'utf8'));
    assert.strictEqual('installerTargets' in dropIn, false, 'drop-in descriptor must strip installerTargets');
    assert.deepStrictEqual(Object.keys(dropIn).sort(), RUST_DESCRIPTOR_KEYS);

    // Repo crew-persona.json retains installerTargets intact
    const repoManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
    assert.ok(repoManifest.installerTargets, 'repo crew-persona.json must retain installerTargets');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('selective multi-harness targeting (--harnesses=opencode,cursor) syncs only selected harnesses and default (omitted) syncs all detected', () => {
  const tmp = makeTmpDir('edgelord-multi-target-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew-config');
    const dirs = seedAllHarnesses(fakeHome);

    const beforeClaude = snapshotTree(dirs.claude);
    const beforeCodex = snapshotTree(dirs.codex);
    const beforeGrok = snapshotTree(dirs.grok);
    const beforeGemini = snapshotTree(path.join(fakeHome, '.gemini'));

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // Selective: only opencode + cursor
    const selReport = syncAllHarnesses({
      env,
      autoPull: false,
      dryRun: false,
      harnesses: ['opencode', 'cursor'],
    });
    assert.deepStrictEqual(selReport.selectedHarnesses, ['opencode', 'cursor']);
    assert.strictEqual(fs.existsSync(path.join(dirs.opencode, 'plugins', 'edgelord.mjs')), true);
    assert.strictEqual(fs.existsSync(path.join(dirs.cursor, 'plugins', 'edgelord', '.cursor-plugin', 'plugin.json')), true);
    assert.deepStrictEqual(snapshotTree(dirs.claude), beforeClaude, '.claude must remain untouched');
    assert.deepStrictEqual(snapshotTree(dirs.codex), beforeCodex, '.codex must remain untouched');
    assert.deepStrictEqual(snapshotTree(dirs.grok), beforeGrok, '.grok must remain untouched');
    assert.deepStrictEqual(snapshotTree(path.join(fakeHome, '.gemini')), beforeGemini, '.gemini must remain untouched');

    // Direct registerPersonaPresence also strips installerTargets
    const reg = registerPersonaPresence({ env, dryRun: false });
    const dropIn = JSON.parse(fs.readFileSync(reg.targetFile, 'utf8'));
    assert.strictEqual('installerTargets' in dropIn, false);
    assert.deepStrictEqual(Object.keys(dropIn).sort(), RUST_DESCRIPTOR_KEYS);

    // Default (no --harness) in dry-run detects all 9 seeded harnesses cleanly with zero "undefined" labels
    const allDry = syncAllHarnesses({ env, autoPull: false, dryRun: true });
    assert.strictEqual(allDry.selectedHarnesses, null);
    for (const id of SUPPORTED_HARNESS_IDS) {
      const entry = allDry.results.find((r) => r.id === id);
      assert.ok(entry && entry.detected, `default sync must detect ${id}`);
      assert.strictEqual(entry.harness, HARNESS_DISPLAY_LABELS[id]);
    }
    const dryText = formatSyncReport(allDry);
    assert.strictEqual(dryText.includes('undefined'), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
