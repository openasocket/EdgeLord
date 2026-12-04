'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const {
  AGY_RULE_START,
  AGY_RULE_END,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('../scripts/antigravity-mode');
const {
  parseCliArgs,
  formatHelpText,
  syncAntigravity,
  syncAllHarnesses,
  formatSyncReport,
} = require('../scripts/install-all');

function makeTmpDir(prefix = 'edgelord-agy-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

test('antigravity-mode CLI parsing and normalization fail closed on invalid/empty values', () => {
  assert.strictEqual(normalizeAntigravityMode(undefined), 'skills');
  assert.strictEqual(normalizeAntigravityMode(null), 'skills');
  assert.strictEqual(normalizeAntigravityMode(''), 'skills');

  for (const skillsAlias of ['skills', 'skill', '1x', 'off', 'disabled', 'false', '0', false, 0, ' SKILLS ']) {
    assert.strictEqual(normalizeAntigravityMode(skillsAlias), 'skills');
  }
  for (const agentsAlias of ['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1', true, 1, ' AGENTS ']) {
    assert.strictEqual(normalizeAntigravityMode(agentsAlias), 'agents');
  }

  for (const bad of ['', '   ', null, undefined, 'bogus', {}, ['skills']]) {
    assert.throws(
      () => normalizeAntigravityMode(bad, '--antigravity-mode', { requireValue: true }),
      /Invalid --antigravity-mode: expected skills or agents/
    );
  }

  const empty = parseCliArgs([]);
  assert.strictEqual(empty.antigravityMode, undefined);
  assert.strictEqual(parseCliArgs(['--antigravity-mode=skills']).antigravityMode, 'skills');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=agents']).antigravityMode, 'agents');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=1x']).antigravityMode, 'skills');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=4x']).antigravityMode, 'agents');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=custom']).antigravityMode, 'agents');
  assert.strictEqual(parseCliArgs(['--antigravity-mode', 'agents']).antigravityMode, 'agents');
  assert.strictEqual(parseCliArgs(['--antigravity-skills']).antigravityMode, 'skills');
  assert.strictEqual(parseCliArgs(['--antigravity-agents']).antigravityMode, 'agents');

  for (const badArgs of [
    ['--antigravity-mode='],
    ['--antigravity-mode=invalid'],
    ['--antigravity-mode'],
    ['--antigravity-mode', '--dry-run'],
  ]) {
    assert.throws(() => parseCliArgs(badArgs), /Invalid --antigravity-mode: expected skills or agents/);
  }

  const helpText = formatHelpText();
  assert.ok(helpText.includes('--antigravity-mode=<skills|agents>'));
  assert.ok(helpText.includes('--antigravity-skills'));
  assert.ok(helpText.includes('--antigravity-agents'));

  const badCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--antigravity-mode=bogus', '--dry-run'],
    { encoding: 'utf8', timeout: 5000 }
  );
  assert.strictEqual(badCli.status, 1);
  assert.match(badCli.stderr, /Invalid --antigravity-mode: expected skills or agents/);

  const emptyCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--antigravity-mode=', '--dry-run'],
    { encoding: 'utf8', timeout: 5000 }
  );
  assert.strictEqual(emptyCli.status, 1);
  assert.match(emptyCli.stderr, /Invalid --antigravity-mode: expected skills or agents/);
});

test('resolveAntigravityMode defaults to skills and respects CLI > CREW_ANTIGRAVITY_MODE precedence', () => {
  assert.strictEqual(resolveAntigravityMode({}, {}), 'skills');
  assert.strictEqual(resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'agents' }), 'agents');
  assert.strictEqual(resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: '4x' }), 'agents');
  assert.strictEqual(
    resolveAntigravityMode({ antigravityMode: 'skills' }, { CREW_ANTIGRAVITY_MODE: 'agents' }),
    'skills'
  );
  assert.strictEqual(
    resolveAntigravityMode({ antigravityMode: 'agents' }, { CREW_ANTIGRAVITY_MODE: 'skills' }),
    'agents'
  );
});

test('standalone syncAllHarnesses round-trips Antigravity skills -> agents with temp HOME and preserves user GEMINI.md', () => {
  const tmp = makeTmpDir('edgelord-agy-roundtrip-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew');
    const xdgDir = path.join(fakeHome, '.config');
    const geminiDir = path.join(fakeHome, '.gemini');
    const geminiMdPath = path.join(geminiDir, 'GEMINI.md');
    const agyPluginsRoot = path.join(geminiDir, 'config', 'plugins');
    const agyPluginDir = path.join(agyPluginsRoot, 'edgelord');
    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // 0. When Antigravity is not installed (or plugin dir wasn't synced), GEMINI.md is never touched
    const fakeHomeAbsent = path.join(tmp, 'home-absent');
    fs.mkdirSync(fakeHomeAbsent, { recursive: true });
    const absentAgy = syncAntigravity(null, fakeHomeAbsent, '0.1.6', { env: baseEnv, dryRun: false });
    assert.strictEqual(absentAgy.detected, false);
    assert.strictEqual(
      fs.existsSync(path.join(fakeHomeAbsent, '.gemini', 'GEMINI.md')),
      false,
      'must not create GEMINI.md when Antigravity is absent'
    );

    const fakeHomeBinOnly = path.join(tmp, 'home-bin-only');
    fs.mkdirSync(fakeHomeBinOnly, { recursive: true });
    const binOnlyAgy = syncAntigravity('/nonexistent/agy', fakeHomeBinOnly, '0.1.6', {
      env: baseEnv,
      dryRun: false,
    });
    assert.strictEqual(binOnlyAgy.detected, true);
    assert.match(binOnlyAgy.action, /mode=skills/);
    assert.strictEqual(
      fs.existsSync(path.join(fakeHomeBinOnly, '.gemini', 'GEMINI.md')),
      false,
      'must not create GEMINI.md when Antigravity plugin dir does not exist / was not synced'
    );

    // 1. Install Antigravity plugins dir + pre-existing user GEMINI.md
    fs.mkdirSync(agyPluginsRoot, { recursive: true });
    const userContent = '# Personal Rules\n\nKeep my custom instructions intact.\n';
    fs.writeFileSync(geminiMdPath, userContent, 'utf8');

    // Dry-run must remain side-effect-free and report mode
    const dryReport = syncAllHarnesses({ env: baseEnv, autoPull: false, dryRun: true });
    assert.strictEqual(dryReport.antigravityMode, 'skills');
    const dryAgy = dryReport.results.find((r) => r.harness === 'Antigravity CLI');
    assert.strictEqual(dryAgy.detected, true);
    assert.match(dryAgy.action, /mode=skills/);
    assert.strictEqual(fs.existsSync(agyPluginDir), false, '--dry-run must not copy plugin dir');
    assert.strictEqual(fs.readFileSync(geminiMdPath, 'utf8'), userContent, '--dry-run must not modify GEMINI.md');

    // 2. Real sync defaults to 1x 'skills' mode
    const skillsReport = syncAllHarnesses({ env: baseEnv, autoPull: false, dryRun: false });
    assert.strictEqual(skillsReport.antigravityMode, 'skills');
    const skillsAgy = skillsReport.results.find((r) => r.harness === 'Antigravity CLI');
    assert.strictEqual(skillsAgy.detected, true);
    assert.match(skillsAgy.action, /mode=skills/);
    assert.match(formatSyncReport(skillsReport), /Antigravity mode\s+:\s+skills/);

    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents')), false, 'skills mode disables agents/');
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'edgelord.md')), true);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'edgelord-redteam.md')), true);
    assert.strictEqual(fs.existsSync(path.join(ROOT, 'agents', 'edgelord.md')), true, 'repo agents/ must remain intact');

    // Authoritative Crew Ruling #2: skills mode drops dangling "agents" key in plugin.json & .cursor-plugin/plugin.json
    const skillsRootManifest = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
    const skillsCursorManifest = JSON.parse(
      fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')
    );
    assert.strictEqual(
      Object.prototype.hasOwnProperty.call(skillsRootManifest, 'agents'),
      false,
      'skills mode must drop "agents" from plugin.json'
    );
    assert.strictEqual(
      Object.prototype.hasOwnProperty.call(skillsCursorManifest, 'agents'),
      false,
      'skills mode must drop "agents" from .cursor-plugin/plugin.json'
    );
    assert.strictEqual(skillsRootManifest.skills, './skills');
    assert.strictEqual(skillsCursorManifest.skills, './skills');

    const skillsGeminiMd = fs.readFileSync(geminiMdPath, 'utf8');
    assert.ok(skillsGeminiMd.includes('# Personal Rules\n\nKeep my custom instructions intact.'));
    assert.ok(skillsGeminiMd.includes(AGY_RULE_START));
    assert.ok(skillsGeminiMd.includes(AGY_RULE_END));
    assert.ok(skillsGeminiMd.includes('Never call `define_subagent`'));

    // 3. Revert to native 4x 'agents' mode (via env override)
    const agentsReport = syncAllHarnesses({
      env: { ...baseEnv, CREW_ANTIGRAVITY_MODE: 'agents' },
      autoPull: false,
      dryRun: false,
    });
    assert.strictEqual(agentsReport.antigravityMode, 'agents');
    const agentsAgy = agentsReport.results.find((r) => r.harness === 'Antigravity CLI');
    assert.match(agentsAgy.action, /mode=agents/);
    assert.match(formatSyncReport(agentsReport), /Antigravity mode\s+:\s+agents/);

    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents.disabled')), false, 'agents mode restores agents/');
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents', 'edgelord.md')), true);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents', 'edgelord-redteam.md')), true);

    const agentsRootManifest = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
    const agentsCursorManifest = JSON.parse(
      fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')
    );
    assert.strictEqual(agentsRootManifest.agents, './agents', 'agents mode must restore "agents": "./agents" in plugin.json');
    assert.strictEqual(
      agentsCursorManifest.agents,
      './agents',
      'agents mode must restore "agents": "./agents" in .cursor-plugin/plugin.json'
    );

    const agentsGeminiMd = fs.readFileSync(geminiMdPath, 'utf8');
    assert.strictEqual(agentsGeminiMd.includes(AGY_RULE_START), false);
    assert.strictEqual(agentsGeminiMd.includes(AGY_RULE_END), false);
    assert.strictEqual(agentsGeminiMd, userContent);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('applyAntigravityPluginMode and syncAntigravityGlobalRule fail closed on symlinks', () => {
  const tmp = makeTmpDir('edgelord-agy-symlink-');
  try {
    const decoyDir = path.join(tmp, 'decoy-dir');
    const decoyFile = path.join(tmp, 'decoy.md');
    fs.mkdirSync(decoyDir, { recursive: true });
    fs.writeFileSync(decoyFile, 'decoy\n', 'utf8');

    // 1. Symlink on agents/ inside pluginDir
    const pluginWithSymAgents = path.join(tmp, 'plugin-sym-agents');
    fs.mkdirSync(pluginWithSymAgents, { recursive: true });
    fs.symlinkSync(decoyDir, path.join(pluginWithSymAgents, 'agents'), 'dir');
    assert.throws(
      () => applyAntigravityPluginMode(pluginWithSymAgents, 'skills'),
      /Refusing symlink at Antigravity plugin agents/
    );

    // 2. Symlink on agents.disabled/ inside pluginDir
    const pluginWithSymDisabled = path.join(tmp, 'plugin-sym-disabled');
    fs.mkdirSync(pluginWithSymDisabled, { recursive: true });
    fs.symlinkSync(decoyDir, path.join(pluginWithSymDisabled, 'agents.disabled'), 'dir');
    assert.throws(
      () => applyAntigravityPluginMode(pluginWithSymDisabled, 'agents'),
      /Refusing symlink at Antigravity plugin agents\.disabled/
    );

    // 3. Symlink on pluginDir itself
    const symPluginDir = path.join(tmp, 'plugin-sym-root');
    fs.symlinkSync(decoyDir, symPluginDir, 'dir');
    assert.throws(
      () => applyAntigravityPluginMode(symPluginDir, 'skills'),
      /Refusing symlink at Antigravity plugin dir/
    );

    // 4. Symlink on GEMINI.md
    const homeSymMd = path.join(tmp, 'home-sym-md');
    fs.mkdirSync(path.join(homeSymMd, '.gemini'), { recursive: true });
    fs.symlinkSync(decoyFile, path.join(homeSymMd, '.gemini', 'GEMINI.md'), 'file');
    assert.throws(
      () => syncAntigravityGlobalRule(homeSymMd, 'skills'),
      /Refusing symlink at Antigravity GEMINI\.md/
    );

    // 5. Symlink on .gemini directory
    const homeSymGemini = path.join(tmp, 'home-sym-gemini');
    fs.mkdirSync(homeSymGemini, { recursive: true });
    fs.symlinkSync(decoyDir, path.join(homeSymGemini, '.gemini'), 'dir');
    assert.throws(
      () => syncAntigravityGlobalRule(homeSymGemini, 'skills'),
      /Refusing symlink at Antigravity \.gemini dir/
    );

    // 6. applyAntigravityPluginMode accepts stopDir so symlinked parent above HOME succeeds while symlink inside HOME still fails
    const realHomeRoot = path.join(tmp, 'real-home-root');
    const symHomeRoot = path.join(tmp, 'sym-home-root');
    const realUserHome = path.join(realHomeRoot, 'user');
    const realPluginDir = path.join(realUserHome, '.gemini', 'config', 'plugins', 'edgelord');
    fs.mkdirSync(path.join(realPluginDir, 'agents'), { recursive: true });
    fs.writeFileSync(path.join(realPluginDir, 'agents', 'edgelord.md'), '# Agent\n', 'utf8');
    fs.writeFileSync(
      path.join(realPluginDir, 'plugin.json'),
      JSON.stringify({ name: 'edgelord', agents: './agents', skills: './skills' }) + '\n',
      'utf8'
    );
    fs.symlinkSync(realHomeRoot, symHomeRoot, 'dir');

    const symUserHome = path.join(symHomeRoot, 'user');
    const symPluginUnderSymHome = path.join(symUserHome, '.gemini', 'config', 'plugins', 'edgelord');
    const stopDirRes = applyAntigravityPluginMode(symPluginUnderSymHome, 'skills', symUserHome);
    assert.strictEqual(stopDirRes.mode, 'skills');
    assert.strictEqual(stopDirRes.changed, true);
    assert.strictEqual(fs.existsSync(path.join(realPluginDir, 'agents.disabled', 'edgelord.md')), true);

    // Round-trip back via options object { stopDir }
    const stopDirOptsRes = applyAntigravityPluginMode(symPluginUnderSymHome, 'agents', { stopDir: symUserHome });
    assert.strictEqual(stopDirOptsRes.mode, 'agents');
    assert.strictEqual(stopDirOptsRes.changed, true);
    assert.strictEqual(fs.existsSync(path.join(realPluginDir, 'agents', 'edgelord.md')), true);

    // Symlink inside stopDir (e.g. .gemini/config/plugins is a symlink) MUST still be rejected
    const homeWithSymPlugins = path.join(tmp, 'home-sym-plugins');
    fs.mkdirSync(path.join(homeWithSymPlugins, '.gemini', 'config'), { recursive: true });
    fs.symlinkSync(decoyDir, path.join(homeWithSymPlugins, '.gemini', 'config', 'plugins'), 'dir');
    assert.throws(
      () =>
        applyAntigravityPluginMode(
          path.join(homeWithSymPlugins, '.gemini', 'config', 'plugins', 'edgelord'),
          'skills',
          homeWithSymPlugins
        ),
      /Refusing symlink at Antigravity plugin dir/
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
