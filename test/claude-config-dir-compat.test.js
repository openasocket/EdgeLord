'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const INSTALLER_SCRIPT = path.join(ROOT, 'scripts', 'install-all.js');

const {
  CLAUDE_DEFAULT_IMPORT_LINE,
  CLAUDE_BRIDGE_START,
  CLAUDE_BRIDGE_END,
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  hasClaudeDefaultImport,
  syncSecondaryClaudeMdHygiene,
  parseCliArgs,
  formatHelpText,
  syncAllHarnesses,
} = require('../scripts/install-all');
const { claudeDir, claudeFallbackDirs } = require('../hooks/lib');
const { detectCrewEnsemble } = require('../hooks/ensemble');

function makeTmpDir(prefix = 'edgelord-claude-compat-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function seedClaudeProfile(dir, { settings = {}, claudeMd = null, marker = 'settings.json' } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  if (marker === 'settings.json') {
    fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify(settings, null, 2) + '\n', 'utf8');
  } else if (marker === '.claude.json') {
    fs.writeFileSync(path.join(dir, '.claude.json'), '{}\n', 'utf8');
  } else if (marker === 'plugins' || marker === 'projects') {
    fs.mkdirSync(path.join(dir, marker), { recursive: true });
  }
  if (claudeMd !== null) {
    fs.writeFileSync(path.join(dir, 'CLAUDE.md'), claudeMd, 'utf8');
  }
}

test('1. multi-profile ~/.claude-* discovery and sync when CLAUDE_CONFIG_DIR is unset (ignores non-profiles & symlinks)', () => {
  const tmp = makeTmpDir('edgelord-multi-claude-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const outsideDir = path.join(tmp, 'outside-victim');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, 'settings.json'), JSON.stringify({ sentinel: true }) + '\n', 'utf8');

    const defaultRoot = path.join(fakeHome, '.claude');
    const fycRoot = path.join(fakeHome, '.claude-fyc');
    const iquintRoot = path.join(fakeHome, '.claude-iquint');
    const emptyScratch = path.join(fakeHome, '.claude-scratch');
    const symlinkSibling = path.join(fakeHome, '.claude-evil');

    seedClaudeProfile(defaultRoot, { settings: { enabledPlugins: {} } });
    seedClaudeProfile(fycRoot, { settings: { enabledPlugins: {} } });
    seedClaudeProfile(iquintRoot, { marker: 'projects' });
    fs.mkdirSync(emptyScratch, { recursive: true });
    fs.writeFileSync(path.join(emptyScratch, 'notes.txt'), 'not a claude profile\n', 'utf8');
    fs.symlinkSync(outsideDir, symlinkSibling, 'dir');

    // Discovery returns default + valid non-symlink sibling profiles only
    assert.equal(isClaudeProfileDirectory(fycRoot), true);
    assert.equal(isClaudeProfileDirectory(iquintRoot), true);
    assert.equal(isClaudeProfileDirectory(emptyScratch), false);
    assert.equal(isClaudeProfileDirectory(symlinkSibling), false);

    const discovered = discoverClaudeConfigRoots(fakeHome, { HOME: fakeHome, PATH: '' }, null);
    assert.deepEqual(discovered, [defaultRoot, fycRoot, iquintRoot]);

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    const report = syncAllHarnesses({
      env,
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });

    const claudeRes = report.results.find((r) => r.id === 'claude');
    assert.ok(claudeRes && claudeRes.detected && !claudeRes.error, `expected claude sync success: ${JSON.stringify(claudeRes)}`);
    assert.deepEqual(claudeRes.profiles, ['.claude', '.claude-fyc', '.claude-iquint']);
    assert.ok(claudeRes.action.includes('across 3 profiles'));

    for (const root of [defaultRoot, fycRoot, iquintRoot]) {
      const settings = JSON.parse(fs.readFileSync(path.join(root, 'settings.json'), 'utf8'));
      assert.equal(settings.enabledPlugins['edgelord@edgelord'], true);
      const cachedSkill = path.join(
        root,
        'plugins',
        'cache',
        'edgelord',
        'edgelord',
        report.version,
        'skills',
        'edgelord',
        'SKILL.md'
      );
      assert.equal(fs.existsSync(cachedSkill), true, `missing cached skill in ${root}`);
      const skillText = fs.readFileSync(cachedSkill, 'utf8');
      assert.match(skillText, /^disable-model-invocation:\s*true$/m, `disable-model-invocation must stay true in ${root}`);
    }

    // Non-profile and symlinked sibling target are completely untouched
    assert.equal(fs.existsSync(path.join(emptyScratch, 'plugins')), false);
    assert.equal(fs.existsSync(path.join(outsideDir, 'plugins')), false);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(outsideDir, 'settings.json'), 'utf8')), { sentinel: true });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('2. explicit CLAUDE_CONFIG_DIR syncs ONLY that target root and leaves ~/.claude and sibling ~/.claude-* untouched', () => {
  const tmp = makeTmpDir('edgelord-explicit-claude-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const defaultRoot = path.join(fakeHome, '.claude');
    const fycRoot = path.join(fakeHome, '.claude-fyc');
    const iquintRoot = path.join(fakeHome, '.claude-iquint');

    seedClaudeProfile(defaultRoot, { settings: { marker: 'default-untouched' } });
    seedClaudeProfile(fycRoot, { settings: { marker: 'fyc-target' } });
    seedClaudeProfile(iquintRoot, { settings: { marker: 'iquint-untouched' } });

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      CLAUDE_CONFIG_DIR: fycRoot,
      PATH: '',
    };

    const discovered = discoverClaudeConfigRoots(fakeHome, env, null);
    assert.deepEqual(discovered, [fycRoot]);

    const report = syncAllHarnesses({
      env,
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudeRes = report.results.find((r) => r.id === 'claude');
    assert.ok(claudeRes && claudeRes.detected && !claudeRes.error);
    assert.deepEqual(claudeRes.profiles, ['.claude-fyc']);

    // Only fycRoot was updated
    const fycSettings = JSON.parse(fs.readFileSync(path.join(fycRoot, 'settings.json'), 'utf8'));
    assert.equal(fycSettings.enabledPlugins['edgelord@edgelord'], true);
    assert.equal(fycSettings.marker, 'fyc-target');
    assert.equal(fs.existsSync(path.join(fycRoot, 'plugins', 'marketplaces', 'edgelord', 'package.json')), true);

    // defaultRoot and iquintRoot are untouched
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(defaultRoot, 'settings.json'), 'utf8')), {
      marker: 'default-untouched',
    });
    assert.equal(fs.existsSync(path.join(defaultRoot, 'plugins')), false);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(iquintRoot, 'settings.json'), 'utf8')), {
      marker: 'iquint-untouched',
    });
    assert.equal(fs.existsSync(path.join(iquintRoot, 'plugins')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. fail-closed symlink rejection on CLAUDE_CONFIG_DIR, ancestor symlinks, CLAUDE.md, settings.json, and plugins/', () => {
  const tmp = makeTmpDir('edgelord-claude-sym-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const outsideDir = path.join(tmp, 'outside');
    const decoyMd = path.join(outsideDir, 'decoy.md');
    const decoySettings = path.join(outsideDir, 'decoy-settings.json');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(decoyMd, 'DECOY_MD_UNTOUCHED\n', 'utf8');
    fs.writeFileSync(decoySettings, '{"decoy":true}\n', 'utf8');

    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // Case A: CLAUDE_CONFIG_DIR itself is a symlink
    const symRoot = path.join(tmp, 'sym-claude-root');
    fs.symlinkSync(outsideDir, symRoot, 'dir');
    const resRoot = syncAllHarnesses({
      env: { ...baseEnv, CLAUDE_CONFIG_DIR: symRoot },
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudeRootRes = resRoot.results.find((r) => r.id === 'claude');
    assert.ok(claudeRootRes.error && /Refusing symlink/.test(claudeRootRes.error), `expected symlink refusal: ${JSON.stringify(claudeRootRes)}`);
    assert.equal(fs.existsSync(path.join(outsideDir, 'plugins')), false);

    // Case B: Ancestor symlink above CLAUDE_CONFIG_DIR outside home
    const symParent = path.join(tmp, 'sym-parent');
    fs.symlinkSync(outsideDir, symParent, 'dir');
    const nestedUnderSym = path.join(symParent, 'sub', '.claude-nested');
    fs.mkdirSync(path.join(outsideDir, 'sub', '.claude-nested'), { recursive: true });
    const resAncestor = syncAllHarnesses({
      env: { ...baseEnv, CLAUDE_CONFIG_DIR: nestedUnderSym },
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudeAncRes = resAncestor.results.find((r) => r.id === 'claude');
    assert.ok(claudeAncRes.error && /Refusing symlink/.test(claudeAncRes.error));
    assert.equal(fs.existsSync(path.join(outsideDir, 'sub', '.claude-nested', 'plugins')), false);

    // Case C: Symlinked CLAUDE.md inside secondary profile
    const defaultRoot = path.join(fakeHome, '.claude');
    seedClaudeProfile(defaultRoot, { claudeMd: '## Primary Rule\nStay crisp.\n' });
    const symMdRoot = path.join(fakeHome, '.claude-symmd');
    seedClaudeProfile(symMdRoot);
    fs.symlinkSync(decoyMd, path.join(symMdRoot, 'CLAUDE.md'), 'file');
    const resMd = syncAllHarnesses({
      env: { ...baseEnv, CLAUDE_CONFIG_DIR: symMdRoot },
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudeMdRes = resMd.results.find((r) => r.id === 'claude');
    assert.ok(claudeMdRes.error && /Refusing symlink/.test(claudeMdRes.error));
    assert.equal(fs.readFileSync(decoyMd, 'utf8'), 'DECOY_MD_UNTOUCHED\n');

    // Case D: Symlinked settings.json inside profile
    const symSettingsRoot = path.join(fakeHome, '.claude-symset');
    fs.mkdirSync(symSettingsRoot, { recursive: true });
    fs.symlinkSync(decoySettings, path.join(symSettingsRoot, 'settings.json'), 'file');
    const resSet = syncAllHarnesses({
      env: { ...baseEnv, CLAUDE_CONFIG_DIR: symSettingsRoot },
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudeSetRes = resSet.results.find((r) => r.id === 'claude');
    assert.ok(claudeSetRes.error && /Refusing symlink/.test(claudeSetRes.error));
    assert.equal(fs.readFileSync(decoySettings, 'utf8'), '{"decoy":true}\n');

    // Case E: Symlinked plugins/ dir inside profile
    const symPluginsRoot = path.join(fakeHome, '.claude-symplug');
    seedClaudeProfile(symPluginsRoot);
    fs.symlinkSync(outsideDir, path.join(symPluginsRoot, 'plugins'), 'dir');
    const resPlug = syncAllHarnesses({
      env: { ...baseEnv, CLAUDE_CONFIG_DIR: symPluginsRoot },
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudePlugRes = resPlug.results.find((r) => r.id === 'claude');
    assert.ok(claudePlugRes.error && /Refusing symlink/.test(claudePlugRes.error));
    assert.equal(fs.existsSync(path.join(outsideDir, 'marketplaces')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. zero duplicate token bloat: secondary CLAUDE.md links @~/.claude/CLAUDE.md, strips duplicate managed blocks, honors CREW_CLAUDE_NO_IMPORT=1, and prunes duplicate skills', () => {
  const tmp = makeTmpDir('edgelord-zero-bloat-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const defaultRoot = path.join(fakeHome, '.claude');
    const fycRoot = path.join(fakeHome, '.claude-fyc');
    const isoRoot = path.join(fakeHome, '.claude-iso');

    const primaryMd = [
      '## Global User Rule',
      'Keep diffs minimal.',
      '',
      CLAUDE_BRIDGE_START,
      'Crew standby bridge from primary profile.',
      CLAUDE_BRIDGE_END,
      '',
    ].join('\n');

    const staleFycMd = [
      'Profile-specific note for FYC.',
      '',
      CLAUDE_BRIDGE_START,
      'Stale duplicate bridge wasting tokens every turn.',
      CLAUDE_BRIDGE_END,
      '',
    ].join('\n');

    seedClaudeProfile(defaultRoot, { claudeMd: primaryMd });
    seedClaudeProfile(fycRoot, { claudeMd: staleFycMd });
    seedClaudeProfile(isoRoot, { claudeMd: 'Isolated profile only.\n' });

    // Plant stale duplicate standalone EdgeLord skill + a third-party skill in secondary profile
    fs.mkdirSync(path.join(fycRoot, 'skills', 'edgelord'), { recursive: true });
    fs.writeFileSync(path.join(fycRoot, 'skills', 'edgelord', 'SKILL.md'), '# stale dup\n', 'utf8');
    fs.mkdirSync(path.join(fycRoot, 'skills', 'user-custom-skill'), { recursive: true });
    fs.writeFileSync(path.join(fycRoot, 'skills', 'user-custom-skill', 'SKILL.md'), '# keep me\n', 'utf8');

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // Sync default + fyc (with default import enabled)
    const report = syncAllHarnesses({
      env,
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
    });
    const claudeRes = report.results.find((r) => r.id === 'claude');
    assert.ok(claudeRes && claudeRes.detected && !claudeRes.error);

    // Primary ~/.claude/CLAUDE.md is never modified or bloated by EdgeLord
    assert.equal(fs.readFileSync(path.join(defaultRoot, 'CLAUDE.md'), 'utf8'), primaryMd);

    // Secondary ~/.claude-fyc/CLAUDE.md links @~/.claude/CLAUDE.md, keeps profile note, strips duplicate bridge
    const fycMdAfter = fs.readFileSync(path.join(fycRoot, 'CLAUDE.md'), 'utf8');
    assert.equal(hasClaudeDefaultImport(fycMdAfter, defaultRoot), true);
    assert.ok(fycMdAfter.startsWith(`${CLAUDE_DEFAULT_IMPORT_LINE}\n`));
    assert.ok(fycMdAfter.includes('Profile-specific note for FYC.'));
    assert.equal(fycMdAfter.includes(CLAUDE_BRIDGE_START), false, 'duplicate managed bridge must be stripped');

    // Strictly idempotent on re-run
    const secondRun = syncSecondaryClaudeMdHygiene(fycRoot, fakeHome, fakeHome, { env });
    assert.equal(secondRun.changed, false);
    assert.equal(secondRun.inheritedDefaultClaudeMd, true);
    assert.equal(secondRun.deduplicatedBlocks, false);

    // Stale duplicate standalone EdgeLord skill pruned while third-party skill remains intact
    assert.equal(fs.existsSync(path.join(fycRoot, 'skills', 'edgelord')), false);
    assert.equal(fs.existsSync(path.join(fycRoot, 'skills', 'user-custom-skill', 'SKILL.md')), true);

    // Opt-out via CREW_CLAUDE_NO_IMPORT=1 leaves secondary profile without @~/.claude/CLAUDE.md
    const optOutRoot = path.join(fakeHome, '.claude-noimport');
    seedClaudeProfile(optOutRoot, { claudeMd: 'Self-contained profile.\n' });
    const optOutSync = syncSecondaryClaudeMdHygiene(optOutRoot, fakeHome, fakeHome, {
      env: { ...env, CREW_CLAUDE_NO_IMPORT: '1' },
    });
    assert.equal(optOutSync.changed, false);
    assert.equal(optOutSync.inheritedDefaultClaudeMd, false);
    const optOutText = fs.readFileSync(path.join(optOutRoot, 'CLAUDE.md'), 'utf8');
    assert.equal(optOutText, 'Self-contained profile.\n');
    assert.equal(optOutText.includes(CLAUDE_DEFAULT_IMPORT_LINE), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. --no-hooks and CREW_MANAGED_INSTALL=1 preserve managed lazy-loading across Claude, Cursor, and OpenCode', () => {
  assert.equal(parseCliArgs([]).noHooks, undefined);
  assert.equal(parseCliArgs(['--no-hooks']).noHooks, true);
  assert.equal(parseCliArgs(['--no-hooks', '--hooks']).noHooks, false);
  assert.ok(formatHelpText().includes('--no-hooks'));

  const tmp = makeTmpDir('edgelord-managed-nohooks-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const defaultRoot = path.join(fakeHome, '.claude');
    const fycRoot = path.join(fakeHome, '.claude-fyc');
    const cursorRoot = path.join(fakeHome, '.cursor');
    const opencodeRoot = path.join(fakeHome, '.config', 'opencode');

    seedClaudeProfile(defaultRoot, { settings: { enabledPlugins: {} } });
    seedClaudeProfile(fycRoot, { settings: { enabledPlugins: {} } });
    fs.mkdirSync(cursorRoot, { recursive: true });
    const initialCursorHooks = JSON.stringify({ version: 1, hooks: { sessionStart: [{ command: 'user-hook' }] } }, null, 2) + '\n';
    fs.writeFileSync(path.join(cursorRoot, 'hooks.json'), initialCursorHooks, 'utf8');
    fs.mkdirSync(opencodeRoot, { recursive: true });

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      CREW_MANAGED_INSTALL: '1',
      PATH: '',
    };

    const cliRes = spawnSync(
      process.execPath,
      [INSTALLER_SCRIPT, '--harness', 'claude,cursor,opencode', '--no-hooks', '--no-pull', '--json'],
      { env, encoding: 'utf8', timeout: 30000 }
    );
    assert.equal(cliRes.status, 0, `expected exit 0: ${cliRes.stderr}`);
    const report = JSON.parse(cliRes.stdout);
    assert.equal(report.noHooks, true);

    // Claude caches are synced across all profiles, but enabledPlugins stays false for managed JIT mode
    for (const root of [defaultRoot, fycRoot]) {
      const settings = JSON.parse(fs.readFileSync(path.join(root, 'settings.json'), 'utf8'));
      assert.equal(settings.enabledPlugins['edgelord@edgelord'], false);
      assert.equal(
        fs.existsSync(path.join(root, 'plugins', 'cache', 'edgelord', 'edgelord', report.version, 'skills', 'edgelord', 'SKILL.md')),
        true
      );
    }

    // Cursor synced plugin bundle but left hooks.json untouched
    assert.equal(fs.existsSync(path.join(cursorRoot, 'plugins', 'edgelord', '.cursor-plugin', 'plugin.json')), true);
    assert.equal(fs.readFileSync(path.join(cursorRoot, 'hooks.json'), 'utf8'), initialCursorHooks);

    // OpenCode skipped eager hook plugin
    assert.equal(fs.existsSync(path.join(opencodeRoot, 'plugins', 'edgelord.mjs')), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('6. hooks/lib.js and hooks/ensemble.js resolve CLAUDE_CONFIG_DIR first with safe read-only fallback to ~/.claude', () => {
  const tmp = makeTmpDir('edgelord-hook-fallback-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const ws = path.join(tmp, 'workspace');
    const outsideDir = path.join(tmp, 'outside');
    const defaultRoot = path.join(fakeHome, '.claude');
    const secondaryRoot = path.join(fakeHome, '.claude-iquint');

    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'neckbeard'), { recursive: true });
    fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'rainmaker'), { recursive: true });
    // Symlinked cache entry in ~/.claude must be ignored fail-closed
    fs.symlinkSync(outsideDir, path.join(defaultRoot, 'plugins', 'cache', 'hipster'), 'dir');

    // Secondary profile has propellerhead cached, and explicitly disables rainmaker
    fs.mkdirSync(path.join(secondaryRoot, 'plugins', 'cache', 'propellerhead'), { recursive: true });
    fs.writeFileSync(
      path.join(secondaryRoot, 'settings.json'),
      JSON.stringify({ enabledPlugins: { 'rainmaker@rainmaker': false } }, null, 2) + '\n',
      'utf8'
    );

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CREW_CONFIG_DIR: crewDir,
      CLAUDE_CONFIG_DIR: secondaryRoot,
      CLAUDECODE: '1',
    };

    assert.equal(claudeDir(env), secondaryRoot);
    assert.deepEqual(claudeFallbackDirs(env), [secondaryRoot, defaultRoot]);
    assert.deepEqual(claudeFallbackDirs({ HOME: fakeHome }), [defaultRoot]);

    const ens = detectCrewEnsemble('edgelord', ws, env);
    assert.ok(ens.installedPeers.includes('edgelord'), 'self always included');
    assert.ok(ens.installedPeers.includes('propellerhead'), 'peer from active CLAUDE_CONFIG_DIR detected');
    assert.ok(ens.installedPeers.includes('neckbeard'), 'peer missing in CLAUDE_CONFIG_DIR falls back safely to ~/.claude');
    assert.equal(
      ens.installedPeers.includes('rainmaker'),
      false,
      'explicit enabledPlugins=false in active CLAUDE_CONFIG_DIR must not be overridden by ~/.claude fallback'
    );
    assert.equal(
      ens.installedPeers.includes('hipster'),
      false,
      'symlinked plugin dir in ~/.claude fallback must be ignored fail-closed'
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
