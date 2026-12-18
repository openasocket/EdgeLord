'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  parseCliArgs,
  syncAllHarnesses,
  formatSyncReport,
} = require('../scripts/install-all');
const {
  normalizeToolingMode,
  getStandaloneConfigPath,
  resolveInstallerToolingOptions,
  persistStandaloneToolingConfig,
  readGraphOwner,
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
} = require('../hooks/tooling');

const ROOT = path.join(__dirname, '..');

function p(rel) {
  return path.join(ROOT, rel);
}

function readText(rel) {
  return fs.readFileSync(p(rel), 'utf8');
}

function makeRealTmpDir(prefix = 'edgelord-tooling-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function writeExecutableStub(dir, name) {
  fs.mkdirSync(dir, { recursive: true });
  const isWin = process.platform === 'win32';
  const filePath = path.join(dir, isWin ? `${name}.cmd` : name);
  const content = isWin ? '@echo off\r\nexit /b 0\r\n' : '#!/bin/sh\nexit 0\n';
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o755 });
  if (!isWin) fs.chmodSync(filePath, 0o755);
  return filePath;
}

function listCandidateTextFiles() {
  const gitRes = spawnSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8', timeout: 5000 });
  const files = new Set();
  if (gitRes.status === 0 && gitRes.stdout) {
    for (const line of gitRes.stdout.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) files.add(trimmed);
    }
  }
  for (const extra of [
    '.gitignore',
    'AGENTS.md',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'hooks/tooling.js',
    'scripts/install-all.js',
    'scripts/codex-config.js',
    'test/graph-nav.test.js',
  ]) {
    if (fs.existsSync(p(extra))) files.add(extra);
  }
  const textExtRe = /\.(?:md|mdc|js|mjs|cjs|json|jsonl|yaml|yml|toml|py|txt|sh)$/i;
  return [...files].filter((rel) => {
    const base = path.basename(rel);
    return base === '.gitignore' || textExtRe.test(base);
  });
}

test('standalone EdgeLord instructions enforce validate-environment-first lazy-load contract for SlopTimize and Graph Nav (<= 4 lines each)', () => {
  const targets = [
    'AGENTS.md',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
  ];

  for (const rel of targets) {
    const text = readText(rel);

    // 1. Graph navigation lazy-load contract
    const graphLines = text
      .split(/\r?\n/)
      .filter((line) => /Graph Nav|graph-navigation\.md|crew-graph/i.test(line));

    assert.ok(graphLines.length >= 1, `${rel} must contain the standalone graph navigation lazy-load pointer`);
    assert.ok(
      graphLines.length <= 4,
      `${rel} graph navigation pointer must stay <= 4 lines (got ${graphLines.length})`
    );

    const graphBlock = graphLines.join('\n');
    for (const required of [
      'CREW_GRAPH_NAVIGATION_MODE=disabled',
      'command -v crew-graph',
      '.crew/graph.json',
      'crew-flashmob graph build',
      '$CREW_CONFIG_DIR/graph-owner.json',
      'owner: "crew-flashmob"',
      'crew-graph build --json --owner edgelord --respect-owner',
      'graph-navigation.md',
      '$CREW_GRAPH_NAVIGATION_PROMPT',
      'executiveModel.graphNavigationPromptPath',
      '$CREW_CONFIG_DIR/registry.json',
      'GRAPH-ABSENT: reason=',
      'COVERAGE',
    ]) {
      assert.ok(graphBlock.includes(required), `${rel} graph nav pointer missing required token: ${required}`);
    }

    // Must never AND `command -v crew-graph` with `test -f .crew/graph.json` to skip before bootstrapping
    assert.strictEqual(
      /test\s+-f\s+\.crew\/graph\.json/.test(graphBlock),
      false,
      `${rel} must not gate out crew-graph bootstrap with self-defeating "test -f .crew/graph.json"`
    );
    assert.match(graphBlock, /skip\s+non-code\/single-file\/literal-grep/i, `${rel} must skip non-code/single-file/literal-grep tasks`);
    assert.match(graphBlock, /if\s+`\.crew\/graph\.json`\s+missing,\s+bootstrap/i, `${rel} must bootstrap missing .crew/graph.json`);

    const validateGraphIdx = graphBlock.search(/validate\s+`command -v crew-graph`/i);
    const bootstrapGraphIdx = graphBlock.search(/bootstrap/i);
    const lazyGraphIdx = graphBlock.search(/lazy-load\s+`graph-navigation\.md`/i);
    assert.ok(
      validateGraphIdx !== -1 && bootstrapGraphIdx !== -1 && lazyGraphIdx !== -1 &&
      validateGraphIdx < bootstrapGraphIdx && bootstrapGraphIdx < lazyGraphIdx,
      `${rel} must validate command -v crew-graph -> bootstrap missing .crew/graph.json -> lazy-load graph-navigation.md`
    );
    assert.match(graphBlock, /absent edges never prove/i, `${rel} must preserve EdgeLord invariant that missing graph edges never prove safety`);

    // 2. SlopTimize (`st`) lazy-load contract
    const slopLines = text
      .split(/\r?\n/)
      .filter((line) => /SlopTimize|sloptimize\.md|CREW_SLOPTIMIZE/i.test(line));

    assert.ok(slopLines.length >= 1, `${rel} must contain the standalone SlopTimize lazy-load pointer`);
    assert.ok(
      slopLines.length <= 4,
      `${rel} SlopTimize pointer must stay <= 4 lines (got ${slopLines.length})`
    );

    const slopBlock = slopLines.join('\n');
    for (const required of [
      'ST_DISABLED',
      'CREW_SLOPTIMIZE_MODE',
      'command -v st',
      'sloptimize.md',
      '$CREW_SLOPTIMIZE_PROMPT',
      'executiveModel.sloptimizePromptPath',
      '$CREW_CONFIG_DIR/registry.json',
      'zero `st` prefixing',
    ]) {
      assert.ok(slopBlock.includes(required), `${rel} SlopTimize pointer missing required token: ${required}`);
    }

    const validateSlopIdx = slopBlock.search(/validate/i);
    const lazySlopIdx = slopBlock.search(/lazy-load\s+`sloptimize\.md`/i);
    assert.ok(
      validateSlopIdx !== -1 && lazySlopIdx !== -1 && validateSlopIdx < lazySlopIdx,
      `${rel} must require validating environment BEFORE lazy-loading sloptimize.md`
    );
  }

  // Keep AGENTS.md and skills/edgelord/SKILL.md byte-for-byte in sync
  const agents = readText('AGENTS.md').trim();
  const skillBody = readText('skills/edgelord/SKILL.md').replace(/^---[\s\S]*?---\s*/, '').trim();
  assert.strictEqual(skillBody, agents);
});

test('installer CLI flag parsing accepts tri-state SlopTimize/Graph-Nav flags and fails closed on invalid values', () => {
  // Default (no flags) leaves overrides undefined so env inheritance applies
  const empty = parseCliArgs([]);
  assert.strictEqual(empty.sloptimizeMode, undefined);
  assert.strictEqual(empty.graphNavigationMode, undefined);
  assert.strictEqual(empty.dryRun, false);
  assert.strictEqual(empty.json, false);
  assert.strictEqual(empty.autoPull, false);
  assert.strictEqual(parseCliArgs(['--pull']).autoPull, true);
  assert.strictEqual(parseCliArgs(['--pull', '--no-pull']).autoPull, false);

  // Shorthand enable / disable flags
  const enabled = parseCliArgs(['--sloptimize', '--graph-nav', '--dry-run', '--json', '--no-pull']);
  assert.strictEqual(enabled.sloptimizeMode, 'enabled');
  assert.strictEqual(enabled.graphNavigationMode, 'enabled');
  assert.strictEqual(enabled.dryRun, true);
  assert.strictEqual(enabled.json, true);
  assert.strictEqual(enabled.autoPull, false);

  const disabled = parseCliArgs(['--no-sloptimize', '--no-graph-nav']);
  assert.strictEqual(disabled.sloptimizeMode, 'disabled');
  assert.strictEqual(disabled.graphNavigationMode, 'disabled');

  // Explicit tri-state =auto|=enabled|=disabled and Crew boolean aliases
  assert.strictEqual(parseCliArgs(['--sloptimize=auto']).sloptimizeMode, 'auto');
  assert.strictEqual(parseCliArgs(['--sloptimize=enabled']).sloptimizeMode, 'enabled');
  assert.strictEqual(parseCliArgs(['--sloptimize=disabled']).sloptimizeMode, 'disabled');
  assert.strictEqual(parseCliArgs(['--sloptimize=off']).sloptimizeMode, 'disabled');
  assert.strictEqual(parseCliArgs(['--sloptimize=on']).sloptimizeMode, 'enabled');
  assert.strictEqual(parseCliArgs(['--graph-nav=auto']).graphNavigationMode, 'auto');
  assert.strictEqual(parseCliArgs(['--graph-nav=enabled']).graphNavigationMode, 'enabled');
  assert.strictEqual(parseCliArgs(['--graph-nav=disabled']).graphNavigationMode, 'disabled');

  // Fail-closed invalid-value rejection
  for (const badArgs of [
    ['--sloptimize=invalid'],
    ['--sloptimize='],
    ['--sloptimize=__proto__'],
    ['--graph-nav=bogus'],
    ['--graph-nav='],
    ['--unknown-flag'],
  ]) {
    assert.throws(() => parseCliArgs(badArgs), /Invalid --|Unknown installer option/);
  }
  assert.throws(() => normalizeToolingMode({ mode: 'enabled' }, '--sloptimize'), /Invalid --sloptimize/);
  assert.throws(() => normalizeToolingMode(['auto'], '--graph-nav'), /Invalid --graph-nav/);

  // Real CLI process fails closed with exit code 1 on invalid flag value
  const badCli = spawnSync(process.execPath, [p('scripts/install-all.js'), '--sloptimize=invalid', '--dry-run'], {
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.strictEqual(badCli.status, 1);
  assert.match(badCli.stderr, /Invalid --sloptimize/);

  const badGraphCli = spawnSync(process.execPath, [p('scripts/install-all.js'), '--graph-nav=bogus', '--dry-run'], {
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.strictEqual(badGraphCli.status, 1);
  assert.match(badGraphCli.stderr, /Invalid --graph-nav/);
});

test('installer inherits CREW_SLOPTIMIZE_MODE / CREW_GRAPH_NAVIGATION_MODE from Crew, persists standalone config, and respects --dry-run', () => {
  const tmp = makeRealTmpDir('edgelord-inherit-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const xdgDir = path.join(fakeHome, '.config');
    const crewDir = path.join(tmp, 'crew');
    const promptsDir = path.join(tmp, 'crew-prompts');
    fs.mkdirSync(path.join(xdgDir, 'edgelord'), { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(promptsDir, { recursive: true });

    const sloptimizePrompt = path.join(promptsDir, 'sloptimize.md');
    const graphPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(sloptimizePrompt, '# SlopTimize Test Guide\nUse st when verified.\n', 'utf8');
    fs.writeFileSync(graphPrompt, '# Graph Nav Test Guide\nUse crew-graph when verified.\n', 'utf8');

    // Pre-existing user standalone config must be preserved on merge
    const cfgPath = path.join(xdgDir, 'edgelord', 'config.json');
    fs.writeFileSync(cfgPath, JSON.stringify({ defaultLevel: 'paranoid', defaultPersona: 'ron' }, null, 2) + '\n');

    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
      CREW_SLOPTIMIZE_MODE: 'disabled',
      CREW_GRAPH_NAVIGATION_MODE: 'enabled',
      CREW_SLOPTIMIZE_PROMPT: sloptimizePrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: graphPrompt,
      ST_DISABLED: '1',
    };

    // 1. --dry-run resolves inherited Crew env without modifying config.json
    const dryReport = syncAllHarnesses({ env: baseEnv, dryRun: true, autoPull: false });
    assert.strictEqual(dryReport.tooling.sloptimize, 'disabled');
    assert.strictEqual(dryReport.tooling.graphNavigation, 'enabled');
    assert.strictEqual(dryReport.tooling.sloptimizePromptPath, sloptimizePrompt);
    assert.strictEqual(dryReport.tooling.graphNavigationPromptPath, graphPrompt);
    assert.strictEqual(dryReport.toolingConfig.written, false);
    const untouched = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.strictEqual(untouched.tooling, undefined);
    assert.match(formatSyncReport(dryReport), /sloptimize=disabled · graph-nav=enabled/);

    // 2. Real CLI execution inherits Crew env vars automatically and writes config.json atomically
    const cliRes = spawnSync(process.execPath, [p('scripts/install-all.js'), '--no-pull', '--json'], {
      env: { ...baseEnv },
      encoding: 'utf8',
      timeout: 10000,
    });
    assert.strictEqual(cliRes.status, 0, `installer failed: ${cliRes.stderr}`);
    const parsedReport = JSON.parse(cliRes.stdout);
    assert.strictEqual(parsedReport.tooling.sloptimize, 'disabled');
    assert.strictEqual(parsedReport.tooling.graphNavigation, 'enabled');
    assert.strictEqual(parsedReport.toolingConfig.written, true);

    const saved = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.strictEqual(saved.defaultLevel, 'paranoid', 'must preserve existing defaultLevel');
    assert.strictEqual(saved.defaultPersona, 'ron', 'must preserve existing defaultPersona');
    assert.strictEqual(saved.tooling.sloptimize, 'disabled');
    assert.strictEqual(saved.tooling.graphNavigation, 'enabled');
    assert.strictEqual(saved.tooling.sloptimizePromptPath, sloptimizePrompt);
    assert.strictEqual(saved.tooling.graphNavigationPromptPath, graphPrompt);

    // 3. Explicit CLI flags override inherited Crew env
    const overrideRes = spawnSync(
      process.execPath,
      [p('scripts/install-all.js'), '--no-pull', '--json', '--sloptimize=enabled', '--no-graph-nav'],
      { env: { ...baseEnv }, encoding: 'utf8', timeout: 10000 }
    );
    assert.strictEqual(overrideRes.status, 0, `override installer failed: ${overrideRes.stderr}`);
    const overrideReport = JSON.parse(overrideRes.stdout);
    assert.strictEqual(overrideReport.tooling.sloptimize, 'enabled');
    assert.strictEqual(overrideReport.tooling.graphNavigation, 'disabled');

    // 4. Fallback inheritance from $CREW_CONFIG_DIR/registry.json when env vars are unset
    fs.writeFileSync(
      path.join(crewDir, 'registry.json'),
      JSON.stringify({
        executiveModel: {
          sloptimizePromptPath: sloptimizePrompt,
          graphNavigationPromptPath: graphPrompt,
          toolingIntegration: {
            sloptimize: 'enabled',
            graphNavigation: 'disabled',
          },
        },
      })
    );
    const fromRegistry = resolveInstallerToolingOptions({
      env: { HOME: fakeHome, XDG_CONFIG_HOME: xdgDir, CREW_CONFIG_DIR: crewDir, PATH: '' },
    });
    assert.strictEqual(fromRegistry.sloptimize, 'enabled');
    assert.strictEqual(fromRegistry.graphNavigation, 'disabled');
    assert.strictEqual(fromRegistry.sloptimizePromptPath, sloptimizePrompt);
    assert.strictEqual(fromRegistry.graphNavigationPromptPath, graphPrompt);

    // 5. Symlink protection on config.json persistence
    const symlinkBase = path.join(tmp, 'symlink-xdg');
    const symlinkEdgeDir = path.join(symlinkBase, 'edgelord');
    const decoyTarget = path.join(tmp, 'decoy.json');
    fs.mkdirSync(symlinkEdgeDir, { recursive: true });
    fs.writeFileSync(decoyTarget, '{}');
    fs.symlinkSync(decoyTarget, path.join(symlinkEdgeDir, 'config.json'));
    assert.throws(
      () =>
        persistStandaloneToolingConfig(
          { sloptimize: 'auto', graphNavigation: 'auto' },
          { env: { HOME: fakeHome, XDG_CONFIG_HOME: symlinkBase } }
        ),
      /symlink/i
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runtime environment-validated lazy-load and clean opt-out (disabled / ST_DISABLED=1 / st absent) work end-to-end', () => {
  const tmp = makeRealTmpDir('edgelord-runtime-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const xdgDir = path.join(fakeHome, '.config');
    const crewDir = path.join(tmp, 'crew');
    const stateDir = path.join(tmp, 'state');
    const binDir = path.join(tmp, 'bin');
    const repoWithGraph = path.join(tmp, 'repo-with-graph');
    const repoWithoutGraph = path.join(tmp, 'repo-no-graph');
    const promptsDir = path.join(tmp, 'prompts');

    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(path.join(repoWithGraph, '.crew'), { recursive: true });
    fs.mkdirSync(repoWithoutGraph, { recursive: true });
    fs.mkdirSync(promptsDir, { recursive: true });

    writeExecutableStub(binDir, 'st');
    writeExecutableStub(binDir, 'crew-graph');
    fs.writeFileSync(
      path.join(repoWithGraph, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'edgelord', nodes: [], edges: [] }) + '\n'
    );

    const sloptimizePrompt = path.join(promptsDir, 'sloptimize.md');
    const graphPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(sloptimizePrompt, '# SlopTimize Guide\nValidate first.\n', 'utf8');
    fs.writeFileSync(graphPrompt, '# Graph Navigation Guide\nValidate repo first.\n', 'utf8');

    // Persist auto/auto with prompt paths in standalone config.json
    const commonEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      EDGELORD_STATE_DIR: stateDir,
      CREW_SOLO_PERSONA: 'edgelord',
      PATH: binDir,
    };
    persistStandaloneToolingConfig(
      {
        sloptimize: 'auto',
        graphNavigation: 'auto',
        sloptimizePromptPath: sloptimizePrompt,
        graphNavigationPromptPath: graphPrompt,
      },
      { env: commonEnv }
    );
    assert.strictEqual(fs.existsSync(getStandaloneConfigPath(commonEnv)), true);

    // Case 1: Active environment (st + crew-graph + .crew/graph.json) -> both active & lazy-loadable
    const activePolicy = resolveRuntimeToolingPolicy(repoWithGraph, commonEnv);
    assert.strictEqual(activePolicy.sloptimize.active, true);
    assert.strictEqual(activePolicy.sloptimize.prefixShellCommands, true);
    assert.strictEqual(activePolicy.sloptimize.promptPath, sloptimizePrompt);
    assert.strictEqual(activePolicy.graphNavigation.active, true);
    assert.strictEqual(activePolicy.graphNavigation.crewGraphAvailable, true);
    assert.strictEqual(activePolicy.graphNavigation.localGraphRelPath, '.crew/graph.json');
    assert.strictEqual(activePolicy.graphNavigation.localGraphSource, 'crew-graph');
    assert.strictEqual(activePolicy.graphNavigation.ownedByFlashmob, false);
    assert.strictEqual(activePolicy.graphNavigation.promptPath, graphPrompt);

    assert.strictEqual(formatShellCommand('npm test', repoWithGraph, commonEnv), 'st npm test');
    assert.strictEqual(formatShellCommand('st npm test', repoWithGraph, commonEnv), 'st npm test');

    const loadedSlop = loadLazyToolingPrompt('sloptimize', repoWithGraph, commonEnv);
    assert.strictEqual(loadedSlop.loaded, true);
    assert.match(loadedSlop.content, /SlopTimize Guide/);

    const loadedGraph = loadLazyToolingPrompt('graph-navigation', repoWithGraph, commonEnv);
    assert.strictEqual(loadedGraph.loaded, true);
    assert.match(loadedGraph.content, /Graph Navigation Guide/);

    // SessionStart emits compact active directives without leaking raw host prompt paths
    const activeHook = spawnSync(process.execPath, [p('hooks/session-start.js')], {
      input: JSON.stringify({ session_id: 'rt-active', cwd: repoWithGraph }),
      env: commonEnv,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.strictEqual(activeHook.status, 0);
    assert.match(activeHook.stdout, /st=active\(auto; prefix cmds with st/);
    assert.match(activeHook.stdout, /graph-nav=active\(auto; lazy-load \$CREW_GRAPH_NAVIGATION_PROMPT\)/);
    assert.strictEqual(activeHook.stdout.includes(sloptimizePrompt), false, 'must not leak raw host prompt path in stdout');
    assert.strictEqual(activeHook.stdout.includes(graphPrompt), false, 'must not leak raw host prompt path in stdout');

    // Case 2: Unconfigured repo (no graph.json, no SLOP_SERVER_URL) -> graph-nav inactive & NOT lazy-loaded
    const unconfPolicy = resolveRuntimeToolingPolicy(repoWithoutGraph, commonEnv);
    assert.strictEqual(unconfPolicy.sloptimize.active, true);
    assert.strictEqual(unconfPolicy.graphNavigation.active, false);
    assert.strictEqual(unconfPolicy.graphNavigation.promptPath, null);
    const skippedGraph = loadLazyToolingPrompt('graph-navigation', repoWithoutGraph, commonEnv);
    assert.strictEqual(skippedGraph.loaded, false);
    assert.strictEqual(skippedGraph.content, null);

    // Case 3: Clean opt-out via CREW_SLOPTIMIZE_MODE=disabled & CREW_GRAPH_NAVIGATION_MODE=disabled
    const disabledEnv = {
      ...commonEnv,
      CREW_SLOPTIMIZE_MODE: 'disabled',
      CREW_GRAPH_NAVIGATION_MODE: 'disabled',
    };
    const disabledPolicy = resolveRuntimeToolingPolicy(repoWithGraph, disabledEnv);
    assert.strictEqual(disabledPolicy.sloptimize.active, false);
    assert.strictEqual(disabledPolicy.sloptimize.prefixShellCommands, false);
    assert.strictEqual(disabledPolicy.sloptimize.promptPath, null);
    assert.strictEqual(disabledPolicy.graphNavigation.active, false);
    assert.strictEqual(disabledPolicy.graphNavigation.promptPath, null);
    assert.strictEqual(formatShellCommand('npm test', repoWithGraph, disabledEnv), 'npm test');
    assert.strictEqual(loadLazyToolingPrompt('sloptimize', repoWithGraph, disabledEnv).loaded, false);
    assert.strictEqual(loadLazyToolingPrompt('graph-navigation', repoWithGraph, disabledEnv).loaded, false);
    assert.match(formatToolingContext(repoWithGraph, disabledEnv), /st=disabled\(ordinary cmds; zero st prefixing\)/);
    assert.match(formatToolingContext(repoWithGraph, disabledEnv), /graph-nav=disabled\(rg\/reads\)/);

    // Case 4: ST_DISABLED=1 overrides even explicit enabled mode
    const stDisabledEnv = {
      ...commonEnv,
      CREW_SLOPTIMIZE_MODE: 'enabled',
      ST_DISABLED: '1',
    };
    const stDisabledPolicy = resolveRuntimeToolingPolicy(repoWithGraph, stDisabledEnv);
    assert.strictEqual(stDisabledPolicy.sloptimize.active, false);
    assert.strictEqual(stDisabledPolicy.sloptimize.prefixShellCommands, false);
    assert.strictEqual(formatShellCommand('git status', repoWithGraph, stDisabledEnv), 'git status');
    assert.strictEqual(loadLazyToolingPrompt('sloptimize', repoWithGraph, stDisabledEnv).loaded, false);
    const disabledHook = spawnSync(process.execPath, [p('hooks/session-start.js')], {
      input: JSON.stringify({ session_id: 'rt-st-disabled', cwd: repoWithGraph }),
      env: stDisabledEnv,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.strictEqual(disabledHook.status, 0);
    assert.match(disabledHook.stdout, /st=disabled\(ordinary cmds; zero st prefixing\)/);

    // Case 5: st absent on PATH -> inactive, zero st prefixing even when mode=enabled
    const absentEnv = {
      ...commonEnv,
      PATH: '',
      CREW_SLOPTIMIZE_MODE: 'enabled',
    };
    const absentPolicy = resolveRuntimeToolingPolicy(repoWithGraph, absentEnv);
    assert.strictEqual(absentPolicy.sloptimize.active, false);
    assert.strictEqual(absentPolicy.sloptimize.stAvailable, false);
    assert.strictEqual(formatShellCommand('npm test', repoWithGraph, absentEnv), 'npm test');
    assert.match(formatToolingContext(repoWithGraph, absentEnv), /st=inactive\(st absent; ordinary cmds; zero st prefixing\)/);

    // Case 6: Symlinked prompt path is rejected fail-closed
    const symlinkPrompt = path.join(promptsDir, 'evil-link.md');
    fs.symlinkSync(sloptimizePrompt, symlinkPrompt);
    const symlinkEnv = {
      ...commonEnv,
      CREW_SLOPTIMIZE_PROMPT: symlinkPrompt,
    };
    // Clear persisted fallback so only symlink env candidate is tested
    fs.unlinkSync(getStandaloneConfigPath(commonEnv));
    const symlinkLoad = loadLazyToolingPrompt('sloptimize', repoWithGraph, symlinkEnv);
    assert.strictEqual(symlinkLoad.loaded, false);
    assert.strictEqual(symlinkLoad.promptPath, null);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('zero eager full-guide prompt bloat and zero hardcoded local /Users/... paths in committed files', () => {
  const promptSurfaces = [
    'AGENTS.md',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-gain/SKILL.md',
    'skills/edgelord-memory/SKILL.md',
    'agents/edgelord.md',
    'agents/edgelord-redteam.md',
    'rules/edgelord.mdc',
    '.github/copilot-instructions.md',
    'hooks/lib.js',
    'hooks/tooling.js',
    'hooks/session-start.js',
  ];

  const eagerGuideMarkers = [
    '# Crew Graph Navigation',
    '## 1. Validate Environment First',
    '## 2. Tool Routing',
    '## 3. Scope, Verification & Refresh',
    'st rustygraphify query --graph',
    'st rustygraphify explain --graph',
    'st rustygraphify scan --update',
    'st search --no-graph',
    'ST_GRAPH_BENCHMARK_SAMPLE',
    '# SlopTimize (`st`) — On-Demand',
    '## 1. Validate Environment & Opt-Out First',
    '## 2. Everyday Usage (Token-Condensed Shell Output)',
    'st tee --key',
    'st gain --history',
  ];

  for (const rel of promptSurfaces) {
    const content = readText(rel);
    for (const marker of eagerGuideMarkers) {
      assert.strictEqual(
        content.includes(marker),
        false,
        `${rel} must not inline full guide content (${marker})`
      );
    }
  }

  // Verify solo empty SessionStart stays within <= 1100 token budget across tooling states
  const tmp = makeRealTmpDir('edgelord-graphnav-tok-');
  try {
    const emptyHome = path.join(tmp, 'home');
    const emptyCwd = path.join(tmp, 'repo');
    fs.mkdirSync(emptyHome, { recursive: true });
    fs.mkdirSync(emptyCwd, { recursive: true });
    const env = {
      ...process.env,
      HOME: emptyHome,
      USERPROFILE: emptyHome,
      XDG_CONFIG_HOME: path.join(emptyHome, '.config'),
      CREW_CONFIG_DIR: path.join(tmp, 'crew'),
      EDGELORD_STATE_DIR: path.join(tmp, 'state'),
      CREW_SOLO_PERSONA: 'edgelord',
    };
    delete env.CLAUDE_CONFIG_DIR;
    delete env.CODEX_HOME;
    delete env.COPILOT_HOME;
    const res = spawnSync(process.execPath, [p('hooks/session-start.js')], {
      input: JSON.stringify({ session_id: 'graph-nav-tok-check', cwd: emptyCwd }),
      env,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.strictEqual(res.status, 0);
    const approxTokens = Math.ceil(Buffer.byteLength(res.stdout, 'utf8') / 4);
    assert.ok(approxTokens <= 1100, `solo session-start.js exceeded 1100-token budget: ${approxTokens}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // Scan committed/text files for hardcoded local /Users/<name>, /home/<name>, C:\Users\<name>, or private rustygraphify URLs
  const hardcodedUsersPathRe = new RegExp('/' + 'Users/(?!\\.\\.\\.)[A-Za-z0-9._-]+');
  const hardcodedHomePathRe = new RegExp('/' + 'home/(?!\\.\\.\\.)[A-Za-z0-9._-]+');
  const hardcodedWinUsersPathRe = new RegExp('[A-Za-z]:\\\\Users\\\\(?!\\.\\.\\.)[A-Za-z0-9._-]+');
  const privateRustyUrlRe = new RegExp('openasocket/' + 'rustygraphify', 'i');

  const files = listCandidateTextFiles();
  assert.ok(files.length > 0, 'expected tracked text files to scan');
  for (const rel of files) {
    if (!fs.existsSync(p(rel))) continue;
    const content = readText(rel);
    assert.strictEqual(
      privateRustyUrlRe.test(content),
      false,
      `${rel} must not contain private rustygraphify repo install URLs`
    );
    assert.strictEqual(
      hardcodedUsersPathRe.test(content),
      false,
      `${rel} must not contain hardcoded local /Users/<name> paths`
    );
    if (!rel.startsWith('test/')) {
      assert.strictEqual(
        hardcodedHomePathRe.test(content),
        false,
        `${rel} must not contain hardcoded local /home/<name> paths`
      );
      assert.strictEqual(
        hardcodedWinUsersPathRe.test(content),
        false,
        `${rel} must not contain hardcoded local Windows user paths`
      );
    }
  }
});

test('.gitignore protects /.crew/graph.json, /.propellerhead-graph/, /rustygraphify-out/, and /.sloptimize/ and git ignores nested artifacts', () => {
  assert.strictEqual(fs.existsSync(p('.gitignore')), true, '.gitignore must exist');
  const lines = readText('.gitignore')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  assert.ok(lines.includes('/.crew/graph.json'), '.gitignore must include exact /.crew/graph.json entry');
  assert.ok(lines.includes('/.propellerhead-graph/'), '.gitignore must include exact /.propellerhead-graph/ entry');
  assert.ok(lines.includes('/rustygraphify-out/'), '.gitignore must include exact /rustygraphify-out/ entry');
  assert.ok(lines.includes('/.sloptimize/'), '.gitignore must include exact /.sloptimize/ entry');

  for (const artifact of [
    '.crew/graph.json',
    '.propellerhead-graph/graph.json',
    'rustygraphify-out/graph.json',
    'rustygraphify-out/cache/index.json',
    '.sloptimize/cache.json',
  ]) {
    const check = spawnSync('git', ['check-ignore', '--no-index', artifact], {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.strictEqual(
      check.status,
      0,
      `git check-ignore must ignore ${artifact} (exit=${check.status}, stderr=${check.stderr})`
    );
  }
});

test('Option A graph discovery precedence (.crew > .propellerhead-graph > rustygraphify-out), schema parsing, and crew-flashmob ownership handoff', () => {
  const tmp = makeRealTmpDir('edgelord-option-a-');
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(tmp, 'crew-cfg');
    const binDir = path.join(tmp, 'bin');
    const repo = path.join(tmp, 'repo');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(repo, { recursive: true });
    writeExecutableStub(binDir, 'crew-graph');

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      CREW_CONFIG_DIR: crewDir,
      PATH: binDir,
    };

    // 1. Legacy read-only fallback: rustygraphify-out/graph.json (source/target edges)
    fs.mkdirSync(path.join(repo, 'rustygraphify-out'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, 'rustygraphify-out', 'graph.json'),
      JSON.stringify({
        nodes: [{ id: 'src/a.js' }, { id: 'src/b.js' }],
        edges: [{ source: 'src/a.js', target: 'src/b.js', relation: 'imports' }],
      }) + '\n'
    );
    const legacyDisc = discoverLocalCodeGraph(repo);
    assert.strictEqual(legacyDisc.relPath, 'rustygraphify-out/graph.json');
    assert.strictEqual(legacyDisc.sourceKind, 'rustygraphify');
    const legacyParsed = readLocalCodeGraph(repo);
    assert.strictEqual(legacyParsed.edges.length, 1);
    assert.strictEqual(legacyParsed.edges[0].from, 'src/a.js');
    assert.strictEqual(legacyParsed.edges[0].to, 'src/b.js');

    // 2. Legacy propellerhead.code-graph.v1 overrides rustygraphify-out/graph.json
    fs.mkdirSync(path.join(repo, '.propellerhead-graph'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.propellerhead-graph', 'graph.json'),
      JSON.stringify({
        schema: 'propellerhead.code-graph.v1',
        nodes: [{ id: 'n1', file: 'lib/a.js' }, { id: 'n2', file: 'lib/b.js' }],
        edges: [{ from: 'lib/a.js', to: 'lib/b.js', relation: 'imports' }],
      }) + '\n'
    );
    const propDisc = discoverLocalCodeGraph(repo);
    assert.strictEqual(propDisc.relPath, '.propellerhead-graph/graph.json');
    assert.strictEqual(propDisc.sourceKind, 'propeller-graph');

    // 3. Canonical .crew/graph.json (crew.code-graph.v1) takes highest precedence
    fs.mkdirSync(path.join(repo, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: 'edgelord',
        nodes: [{ id: 'engine/cli.js', file: 'engine/cli.js', language: 'javascript' }],
        edges: [{ from: 'engine/cli.js', to: 'hooks/tooling.js', relation: 'imports' }],
        summary: { nodeCount: 1, edgeCount: 1 },
      }) + '\n'
    );
    const crewDisc = discoverLocalCodeGraph(repo);
    assert.strictEqual(crewDisc.relPath, '.crew/graph.json');
    assert.strictEqual(crewDisc.sourceKind, 'crew-graph');

    const crewParsed = parseCodeGraph(crewDisc.fullPath, { repoRoot: repo });
    assert.strictEqual(crewParsed.schema, 'crew.code-graph.v1');
    assert.strictEqual(crewParsed.owner, 'edgelord');
    assert.strictEqual(crewParsed.sourceKind, 'crew-graph');
    assert.strictEqual(crewParsed.nodes[0].file, 'engine/cli.js');
    assert.strictEqual(crewParsed.edges[0].from, 'engine/cli.js');
    assert.strictEqual(crewParsed.edges[0].to, 'hooks/tooling.js');
    assert.deepStrictEqual(crewParsed.summary, { nodeCount: 1, edgeCount: 1 });

    // 4. Solo mode command passes --owner edgelord --respect-owner
    const soloCmd = buildCrewGraphCommand(repo, env);
    assert.strictEqual(soloCmd.delegate, false);
    assert.strictEqual(soloCmd.readOnly, false);
    assert.strictEqual(soloCmd.command, 'crew-graph');
    assert.deepStrictEqual(soloCmd.args, ['build', '--json', '--owner', 'edgelord', '--respect-owner']);

    // 5. CrewFlashMob takeover via $CREW_CONFIG_DIR/graph-owner.json -> read-only deferral
    fs.writeFileSync(
      path.join(crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', version: '0.5.0' }) + '\n'
    );
    const ownerInfo = readGraphOwner(env);
    assert.strictEqual(ownerInfo.exists, true);
    assert.strictEqual(ownerInfo.ownedByFlashmob, true);
    assert.strictEqual(ownerInfo.owner, 'crew-flashmob');

    const handedOff = resolveGraphOwnership(repo, env);
    assert.strictEqual(handedOff.ownedByFlashmob, true);
    assert.strictEqual(handedOff.readOnly, true);
    assert.strictEqual(handedOff.buildCommand, 'crew-flashmob graph refresh');

    const delegateCmd = buildCrewGraphCommand(repo, env);
    assert.strictEqual(delegateCmd.delegate, true);
    assert.strictEqual(delegateCmd.readOnly, true);
    assert.strictEqual(delegateCmd.command, 'crew-flashmob');
    assert.deepStrictEqual(delegateCmd.args, ['graph', 'refresh']);

    // 5b. When CrewFlashMob owns the graph and .crew/graph.json is missing, bootstrap command is `crew-flashmob graph build`
    const missingGraphRepo = path.join(tmp, 'repo-missing-graph');
    fs.mkdirSync(missingGraphRepo, { recursive: true });
    const missingOwnership = resolveGraphOwnership(missingGraphRepo, env);
    assert.strictEqual(missingOwnership.ownedByFlashmob, true);
    assert.strictEqual(missingOwnership.hasCanonicalGraph, false);
    assert.strictEqual(missingOwnership.buildCommand, 'crew-flashmob graph build');
    const bootstrapCmd = buildCrewGraphCommand(missingGraphRepo, env);
    assert.strictEqual(bootstrapCmd.delegate, true);
    assert.strictEqual(bootstrapCmd.command, 'crew-flashmob');
    assert.deepStrictEqual(bootstrapCmd.args, ['graph', 'build']);
    assert.strictEqual(bootstrapCmd.display, 'crew-flashmob graph build');

    const probe = probeToolingEnvironment(repo, env);
    assert.strictEqual(probe.crewGraphAvailable, true);
    assert.strictEqual(probe.ownedByFlashmob, true);
    assert.match(formatToolingContext(repo, env), /owner=crew-flashmob\(ro\)/);

    // 6. Takeover also triggers from repo .crew/graph.json owner === "crew-flashmob" even without global owner file
    fs.unlinkSync(path.join(crewDir, 'graph-owner.json'));
    fs.writeFileSync(
      path.join(repo, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'crew-flashmob', nodes: [], edges: [] }) + '\n'
    );
    const repoOwned = resolveGraphOwnership(repo, env);
    assert.strictEqual(repoOwned.ownedByFlashmob, true);
    assert.strictEqual(repoOwned.readOnly, true);

    // 7. Fail-closed symlink rejection on $CREW_CONFIG_DIR/graph-owner.json and .crew/graph.json
    const decoyOwner = path.join(tmp, 'decoy-owner.json');
    fs.writeFileSync(decoyOwner, JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob' }) + '\n');
    fs.symlinkSync(decoyOwner, path.join(crewDir, 'graph-owner.json'));
    assert.throws(() => readGraphOwner(env), /symlink/i);

    const symRepo = path.join(tmp, 'sym-repo');
    fs.mkdirSync(path.join(symRepo, '.crew'), { recursive: true });
    fs.symlinkSync(decoyOwner, path.join(symRepo, '.crew', 'graph.json'));
    assert.strictEqual(discoverLocalCodeGraph(symRepo), null);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
