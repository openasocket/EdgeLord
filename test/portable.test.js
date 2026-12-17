'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const PITCH =
  'If a parser, trust boundary, lock, or prompt template can be broken by a hostile payload, race storm, or boundary escape, break it with an executable reproducer before production traffic does.';

function p(rel) {
  return path.join(ROOT, rel);
}

function readText(rel) {
  return fs.readFileSync(p(rel), 'utf8');
}

function readJson(rel) {
  return JSON.parse(readText(rel));
}

function readFileBuf(rel) {
  return fs.readFileSync(p(rel));
}

test('9-harness manifest parity and hook split', () => {
  assert.strictEqual(fs.existsSync(p('hooks/hooks.json')), false);
  assert.strictEqual(fs.existsSync(p('hooks/claude-hooks.json')), true);

  const pkg = readJson('package.json');
  const claudePlugin = readJson('.claude-plugin/plugin.json');
  const codexPlugin = readJson('.codex-plugin/plugin.json');
  assert.ok(Array.isArray(claudePlugin.hooks) && claudePlugin.hooks.some((h) => h.includes('hooks/claude-hooks.json')));
  assert.strictEqual('hooks' in codexPlugin, false, '.codex-plugin/plugin.json must not declare dead hooks key');
  assert.strictEqual(fs.existsSync(p('skills/plugin.json')), false, 'stray skills/plugin.json must be absent');

  const rootPlugin = readJson('plugin.json');
  assert.strictEqual(rootPlugin.version, pkg.version);
  assert.strictEqual(rootPlugin.skills, './skills');

  // Lockstep version parity across all 9 versioned manifests.
  for (const manifestRel of [
    'plugin.json',
    'crew-persona.json',
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.codex-plugin/plugin.json',
    '.cursor-plugin/plugin.json',
    '.github/plugin/plugin.json',
  ]) {
    assert.strictEqual(readJson(manifestRel).version, pkg.version, `${manifestRel} version must match package.json (${pkg.version})`);
  }
  assert.strictEqual(
    readJson('.cursor-plugin/marketplace.json').metadata.version,
    pkg.version,
    `.cursor-plugin/marketplace.json metadata.version must match package.json (${pkg.version})`
  );

  const hasAgentsDir = fs.existsSync(p('agents')) && fs.statSync(p('agents')).isDirectory();
  for (const manifestRel of ['plugin.json', '.cursor-plugin/plugin.json']) {
    const manifest = readJson(manifestRel);
    if (hasAgentsDir) {
      assert.strictEqual(manifest.agents, './agents', `${manifestRel} must declare "agents": "./agents" when agents/ exists`);
    } else {
      assert.strictEqual(manifest.agents, undefined, `${manifestRel} must not declare dangling "agents" when agents/ is absent`);
    }
  }

  for (const manifest of ['plugin.json', '.github/plugin/plugin.json']) {
    assert.strictEqual('hooks' in readJson(manifest), false, `${manifest} must not have a hooks key`);
  }

  const grokMarketplace = readJson('.grok-plugin/marketplace.json');
  assert.strictEqual(grokMarketplace.plugins[0].source, './');

  const geminiExt = readJson('gemini-extension.json');
  assert.strictEqual(geminiExt.contextFileName, 'AGENTS.md');
});

test('required SPEC.md repository layout exists', () => {
  for (const required of [
    'AGENTS.md',
    'README.md',
    'INSTALL.md',
    'LICENSE',
    'SPEC.md',
    'CREW_PROTOCOL.md',
    'crew-persona.json',
    '.github/workflows/ci.yml',
    '.crew/sparks.example.yaml',
    'package.json',
    'plugin.json',
    'gemini-extension.json',
    '.edgelord.json',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.github/copilot-instructions.md',
    '.github/plugin/plugin.json',
    '.grok-plugin/marketplace.json',
    '.opencode/plugins/edgelord.mjs',
    'pi-extension/index.js',
    'pi-extension/package.json',
    'agents/edgelord.md',
    'agents/edgelord-redteam.md',
    'skills/edgelord/SKILL.md',
    'skills/edgelord/agents/openai.yaml',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-fuzz/agents/openai.yaml',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-chaos/agents/openai.yaml',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-redteam/agents/openai.yaml',
    'skills/edgelord-gain/SKILL.md',
    'skills/edgelord-gain/agents/openai.yaml',
    'skills/edgelord-memory/SKILL.md',
    'skills/edgelord-memory/agents/openai.yaml',
    'hooks/claude-hooks.json',
    'hooks/lib.js',
    'hooks/ensemble.js',
    'hooks/corpus.js',
    'hooks/campaign.js',
    'hooks/memory.js',
    'hooks/guard.js',
    'hooks/prompt.js',
    'hooks/session-start.js',
    'hooks/subagent-start.js',
    'scripts/install-all.js',
    'scripts/build-assets.py',
    'assets/logo.png',
    'assets/logo-dark.png',
    'assets/ron-logo.png',
    'assets/ron-logo-dark.png',
    'assets/ronica-logo.png',
    'assets/ronica-logo-dark.png',
    'assets/duo-hero.png',
    'assets/favicon.ico',
    'assets/edgelord.icns',
    'assets/apple-touch-icon.png',
    'assets/badge.svg',
    'assets/badge.png',
    'assets/seal.svg',
    'assets/seal.png',
    'assets/seal-dark.svg',
    'assets/seal-dark.png',
    'assets/seal-light.svg',
    'assets/seal-light.png',
    'assets/seal-ronica.svg',
    'assets/seal-ronica.png',
    'assets/seal-ronica-dark.svg',
    'assets/seal-ronica-dark.png',
    'assets/seal-ronica-light.svg',
    'assets/seal-ronica-light.png',
    'assets/seal-ron.svg',
    'assets/seal-ron.png',
    'assets/seal-ron-dark.svg',
    'assets/seal-ron-dark.png',
    'assets/seal-ron-light.svg',
    'assets/seal-ron-light.png',
    'assets/ronica-seal.svg',
    'assets/ronica-seal.png',
    'assets/ron-seal.svg',
    'assets/ron-seal.png',
  ]) {
    assert.strictEqual(fs.existsSync(p(required)), true, `${required} must exist`);
  }

  const ciYaml = readText('.github/workflows/ci.yml');
  assert.match(ciYaml, /contents:\s*read/, '.github/workflows/ci.yml must declare contents: read permission');

  const pkg = readJson('package.json');
  assert.ok(
    Array.isArray(pkg.files) && pkg.files.length > 0 && pkg.files.every((entry) => typeof entry === 'string' && entry.trim().length > 0),
    'package.json must define a non-empty string array "files" allowlist'
  );
  const disallowedInFiles = [
    /\.png$/i,
    /\.icns$/i,
    /^assets(?:\/|$)/,
    /^test(?:\/|$)/,
    /^scripts\/build-assets\.py$/,
    /^\.edgelord\.json$/,
    /^\.maestro(?:\/|$)/,
    /^\.crew\/flashmob(?:\/|$)/,
    /^\.local(?:\/|$)/,
  ];
  for (const entry of pkg.files) {
    for (const re of disallowedInFiles) {
      assert.strictEqual(re.test(entry), false, `package.json files allowlist must exclude ${entry} (matched ${re})`);
    }
  }
  for (const requiredFileEntry of ['INSTALL.md', 'README.md', 'plugin.json', 'crew-persona.json', 'engine/', 'lib/', 'hooks/', 'skills/', 'scripts/install-all.js']) {
    assert.ok(pkg.files.includes(requiredFileEntry), `package.json files allowlist must include ${requiredFileEntry}`);
  }
  assert.strictEqual(pkg.bin['edgelord-chaos'], './engine/cli.js', 'package.json bin must expose edgelord-chaos -> ./engine/cli.js');
  assert.strictEqual(pkg.scripts['chaos:run'], 'node engine/cli.js', 'package.json scripts must expose chaos:run -> node engine/cli.js');
  const gitignoreLines = readText('.gitignore')
    .split(/\r?\n/)
    .map((line) => line.trim());
  assert.ok(gitignoreLines.includes('.local/'), '.gitignore must exclude .local/ raw chaos/fuzz logs');
});

test('AGENTS.md and skills/edgelord/SKILL.md parity and line limits', () => {
  const skillRaw = readText('skills/edgelord/SKILL.md');
  const skillBody = skillRaw.replace(/^---[\s\S]*?---\s*/, '');
  const agents = readText('AGENTS.md');

  assert.ok(agents.trimEnd().split('\n').length <= 110, 'AGENTS.md must be <= 110 lines');
  assert.strictEqual(skillBody.trim(), agents.trim(), 'skills/edgelord/SKILL.md body after frontmatter must match AGENTS.md identically');

  for (const requiredPhrase of [
    'Ruckus Ronnie',
    'Ruckus Ron',
    'Ruckus Ronica',
    'The Hostile Escalation Ladder',
    'Broken-or-Bulletproof:',
    'No-Happy-Path-Mocks:',
    'Logged-to-Inbox:',
    '.edgelord.json',
    '.rainmaker-inbox.jsonl',
    'different model family',
    'CREW_PORT_BASE',
    'CREW_DB_PATH',
    'INV-LLM-07',
    '[CREW-PUSHBACK]',
    'Grounded Candor (Anti-Sycophancy)',
    'No Filler Praise:',
    'Evidence-Only Approval:',
    'Gates Before Agreement:',
    'social pressure',
    'Crew: EdgeLord',
    'CREW_GIT_TRAILERS=0',
    'gitTrailers',
    'bulleted body',
    '## What\'s Changed',
    '--generate-notes',
  ]) {
    assert.ok(agents.includes(requiredPhrase), `AGENTS.md missing required phrase: ${requiredPhrase}`);
  }

  const redteamSkill = readText('skills/edgelord-redteam/SKILL.md');
  for (const requiredRedteam of [
    'different model family',
    '>= 2',
    'CREW_PORT_BASE',
    'CREW_DB_PATH',
    'Verbatim stdout:',
    'INV-LLM-07',
    '[CREW-PUSHBACK id=PB-01 from=edgelord severity=hard-block]',
  ]) {
    assert.ok(redteamSkill.includes(requiredRedteam), `skills/edgelord-redteam/SKILL.md missing required phrase: ${requiredRedteam}`);
  }
});

test('standalone Micro-Spark hook in skills/edgelord/SKILL.md and AGENTS.md enforces gates, triggers, format, Wave 1 exclusion, and byte budgets', () => {
  const skillRaw = readText('skills/edgelord/SKILL.md');
  const agentsRaw = readText('AGENTS.md');

  // (e) SKILL.md byte budget + disable-model-invocation: true + description <= 140 B
  const skillBytes = Buffer.byteLength(skillRaw, 'utf8');
  const agentsBytes = Buffer.byteLength(agentsRaw, 'utf8');
  assert.ok(skillBytes <= 4400, `skills/edgelord/SKILL.md exceeded <= 4400 B solo budget (${skillBytes} B)`);
  assert.ok(skillBytes <= 8192, `skills/edgelord/SKILL.md exceeded <= 8192 B hard skill budget (${skillBytes} B)`);
  assert.ok(agentsBytes <= 4400, `AGENTS.md exceeded <= 4400 B solo budget (${agentsBytes} B)`);

  const fmMatch = skillRaw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  assert.ok(fmMatch, 'skills/edgelord/SKILL.md must declare YAML frontmatter');
  assert.match(fmMatch[1], /^disable-model-invocation:\s*true$/m, 'skills/edgelord/SKILL.md must keep disable-model-invocation: true');
  const descMatch = fmMatch[1].match(/^description:\s*"([^"]*)"$/m);
  assert.ok(descMatch && descMatch[1].trim().length > 0, 'skills/edgelord/SKILL.md must declare non-empty quoted description');
  assert.ok(
    Buffer.byteLength(descMatch[1], 'utf8') <= 140,
    `skills/edgelord/SKILL.md description exceeded <= 140 B (${Buffer.byteLength(descMatch[1], 'utf8')} B)`
  );

  const sparkLines = new Map();
  for (const rel of ['skills/edgelord/SKILL.md', 'AGENTS.md']) {
    const lines = readText(rel).split(/\r?\n/);
    const graphIdx = lines.findIndex((l) => /^- \*\*Graph Nav:\*\*/.test(l));
    const sparkIndices = lines
      .map((l, i) => (/^- \*\*Micro-Spark:\*\*/.test(l) ? i : -1))
      .filter((i) => i !== -1);
    assert.strictEqual(sparkIndices.length, 1, `${rel} must declare exactly one Micro-Spark bullet (found ${sparkIndices.length})`);
    const sparkIdx = sparkIndices[0];
    assert.ok(graphIdx !== -1 && sparkIdx === graphIdx + 1, `${rel} must place Micro-Spark bullet directly beside Graph Nav`);

    const sparkLine = lines[sparkIdx];
    sparkLines.set(rel, sparkLine);
    const sparkBytes = Buffer.byteLength(sparkLine, 'utf8');
    assert.ok(sparkBytes <= 480, `${rel} Micro-Spark bullet exceeded <= 480 B budget (${sparkBytes} B)`);

    // (a) Gate & zero-bloat skip conditions
    for (const gateToken of [
      'CREW_MICROSPARK!=off',
      'CREW_MICROSPARK_STANDALONE!=0',
      '$CREW_CONFIG_DIR/microspark.json',
      '0-tok skip: off/trivial/no CLI',
    ]) {
      assert.ok(sparkLine.includes(gateToken), `${rel} Micro-Spark bullet missing gate/skip condition: ${gateToken}`);
    }

    // (b) EdgeLord standalone triggers (WHEN to use)
    const whenMatch = sparkLine.match(/When:\s*([^.]+)\./);
    assert.ok(whenMatch, `${rel} Micro-Spark bullet must include explicit "When: ..." trigger clause`);
    const whenClause = whenMatch[1];
    for (const trigger of ['adversarial tests', 'Wave 2 sharpen', 'repair inversion']) {
      assert.ok(whenClause.includes(trigger), `${rel} Micro-Spark When clause missing standalone trigger: ${trigger}`);
    }

    // (d) Wave 1 divergence exclusion (Wave 2 sharpen / standalone only)
    assert.ok(whenClause.includes('never Wave 1'), `${rel} Micro-Spark When clause must explicitly exclude Wave 1 ("never Wave 1")`);
    const unnegatedWave1 = sparkLine.replace(/never\s+Wave\s*1/gi, '');
    assert.strictEqual(
      /\bWave\s*1\b/i.test(unnegatedWave1),
      false,
      `${rel} Micro-Spark bullet must not permit Wave 1 divergence outside "never Wave 1"`
    );

    // (c) SPARK_HYPOTHESIS | wire format & toggle command (HOW to use)
    const howMatch = sparkLine.match(/How:\s*(.+)$/);
    assert.ok(howMatch, `${rel} Micro-Spark bullet must include explicit "How: ..." clause`);
    const howClause = howMatch[1];
    for (const howToken of [
      '1 zero-tool HARD-constraint check',
      'hostile/degenerate',
      '1-3',
      '`SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target=<t> | hypothesis=<h> | check=<c>`',
      '`crew-flashmob microspark toggle|persona-contract --persona edgelord`',
    ]) {
      assert.ok(howClause.includes(howToken), `${rel} Micro-Spark How clause missing required contract token: ${howToken}`);
    }
  }

  assert.strictEqual(
    sparkLines.get('skills/edgelord/SKILL.md'),
    sparkLines.get('AGENTS.md'),
    'Micro-Spark bullet in skills/edgelord/SKILL.md and AGENTS.md must match byte-for-byte'
  );
});

test('shared pitch across all 9-harness manifests and zero local paths', () => {
  assert.strictEqual(readJson('package.json').description, PITCH);
  assert.strictEqual(readJson('plugin.json').description, PITCH);
  assert.strictEqual(readJson('gemini-extension.json').description, PITCH);
  assert.strictEqual(readJson('.claude-plugin/plugin.json').description, PITCH);
  const claudeMp = readJson('.claude-plugin/marketplace.json');
  assert.strictEqual(claudeMp.description, PITCH);
  assert.strictEqual(claudeMp.plugins[0].description, PITCH);
  assert.strictEqual(readJson('.codex-plugin/plugin.json').description, PITCH);
  assert.strictEqual(readJson('.cursor-plugin/plugin.json').description, PITCH);
  const cursorMp = readJson('.cursor-plugin/marketplace.json');
  assert.strictEqual(cursorMp.metadata.description, PITCH);
  assert.strictEqual(cursorMp.plugins[0].description, PITCH);
  assert.strictEqual(readJson('.github/plugin/plugin.json').description, PITCH);
  assert.strictEqual(readJson('.grok-plugin/marketplace.json').plugins[0].description, PITCH);

  const readme = readText('README.md');
  for (const requiredSnippet of [
    PITCH,
    'claude plugin marketplace add openasocket/EdgeLord',
    'claude plugin install edgelord@edgelord',
    'codex plugin marketplace add openasocket/EdgeLord',
    'codex plugin add edgelord@edgelord',
    'copilot plugin marketplace add openasocket/EdgeLord',
    'copilot plugin install edgelord@edgelord',
    'grok plugin install openasocket/EdgeLord --trust',
    'agy plugin install https://github.com/openasocket/EdgeLord',
    'gemini extensions install https://github.com/openasocket/EdgeLord',
    'scripts/install-all.js',
    'assets/duo-hero.png',
    'assets/seal-dark.png',
    'assets/seal-light.png',
    'assets/seal-ronica-dark.png',
    'assets/seal-ronica-light.png',
    'assets/seal-ron-dark.png',
    'assets/seal-ron-light.png',
    'assets/ron-seal.png',
    'assets/ronica-seal.png',
  ]) {
    assert.ok(readme.includes(requiredSnippet), `README.md missing: ${requiredSnippet}`);
  }

  const logoPng = readFileBuf('assets/logo.png');
  const ronicaLogoPng = readFileBuf('assets/ronica-logo.png');
  assert.strictEqual(Buffer.compare(logoPng, ronicaLogoPng), 0, 'assets/logo.png must default to Ruckus Ronica');

  const trackedFiles = [
    'AGENTS.md',
    'README.md',
    'INSTALL.md',
    'package.json',
    'plugin.json',
    'gemini-extension.json',
    '.edgelord.json',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-gain/SKILL.md',
    'skills/edgelord-memory/SKILL.md',
    'crew-persona.json',
    '.crew/sparks.example.yaml',
    'agents/edgelord.md',
    'agents/edgelord-redteam.md',
  ];
  const unixLocalPathRe = new RegExp('/' + '(?:Users|home)/(?!\\.\\.\\.)[A-Za-z0-9._-]+');
  const winLocalPathRe = new RegExp('[A-Za-z]:\\\\Users\\\\(?!\\.\\.\\.)[A-Za-z0-9._-]+');
  for (const rel of trackedFiles) {
    const content = readText(rel);
    assert.ok(!unixLocalPathRe.test(content), `${rel} must not contain local Unix user home directory paths`);
    assert.ok(!winLocalPathRe.test(content), `${rel} must not contain local Windows user home directory paths`);
  }
});

test('Pi and OpenCode ESM adapters load and parse commands cleanly', async () => {
  const piMod = await import('../pi-extension/index.js');
  assert.strictEqual(typeof piMod.default, 'function');
  assert.deepStrictEqual(piMod.parseEdgelordCommand('paranoid'), { type: 'set-level', level: 'paranoid' });
  assert.deepStrictEqual(piMod.parseEdgelordCommand('persona ronica'), { type: 'persona', value: 'ronica' });

  const ocMod = await import('../.opencode/plugins/edgelord.mjs');
  assert.strictEqual(ocMod.default.id, 'edgelord');
  assert.strictEqual(typeof ocMod.default.setup, 'function');
});

test('user-facing docs, skills, agents, and templates use proactive fault/failure-point vernacular (zero post-incident breach framing)', () => {
  const userFacingFiles = [
    'AGENTS.md',
    'README.md',
    'INSTALL.md',
    'SPEC.md',
    'CREW_PROTOCOL.md',
    '.github/copilot-instructions.md',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-gain/SKILL.md',
    'skills/edgelord-memory/SKILL.md',
    '.crew/sparks.example.yaml',
    'agents/edgelord.md',
    'agents/edgelord-redteam.md',
  ];
  const forbiddenVernacular = [
    /\b0[- ]breach(?:es)?\b/i,
    /\bstatus=<BREACH\|/i,
    /\bstatus=BREACH\b/,
    /\bbreaches=/i,
    /Breaches \/ survivors:/i,
    /\bsurviving breach(?:es)?\b/i,
    /\bopen breach(?:\(es\)|es)\b/i,
  ];
  for (const rel of userFacingFiles) {
    const text = readText(rel);
    for (const re of forbiddenVernacular) {
      assert.strictEqual(re.test(text), false, `${rel} must not contain deprecated breach framing matching ${re}`);
    }
  }
});

test('crew-persona.json matches locked §4.5 self-describing schema and actual skills/ directories', () => {
  const pkg = readJson('package.json');
  const manifest = readJson('crew-persona.json');
  const actualSkills = fs
    .readdirSync(p('skills'), { withFileTypes: true })
    .filter((ent) => ent.isDirectory())
    .map((ent) => ent.name)
    .sort();

  assert.strictEqual(manifest.schemaVersion, 1);
  assert.strictEqual(manifest.id, 'edgelord');
  assert.strictEqual(manifest.handle, 'EdgeLord');
  assert.strictEqual(manifest.version, pkg.version);
  assert.strictEqual(manifest.kind, 'universal');
  assert.strictEqual(manifest.squad, 'build');
  assert.strictEqual(manifest.pipelinePriority, 60);
  assert.strictEqual(manifest.storeFile, '.edgelord.json');
  assert.strictEqual(manifest.wireEnvelope, '[EDGELORD-REPORT]');
  assert.deepStrictEqual(manifest.alterEgos, [
    { id: 'ron', name: 'Ruckus Ron' },
    { id: 'ronica', name: 'Ruckus Ronica' },
  ]);
  assert.strictEqual(manifest.themePosture, 'dark-only');
  assert.deepStrictEqual(manifest.gates, ['Broken-or-Bulletproof', 'No-Mocks', 'Logged-to-Inbox']);
  assert.strictEqual(
    manifest.pushbackDomain,
    'Mocked security proofs, untested concurrency/TOCTOU races, unlogged breaches, boundary escapes'
  );
  assert.deepStrictEqual([...manifest.skills].sort(), actualSkills);
  assert.strictEqual(manifest.memoryNamespace, 'memory/agents/edgelord');
  assert.strictEqual(manifest.enclaveAware, true);
  assert.strictEqual(manifest.installerScript, 'scripts/install-all.js');
  assert.deepStrictEqual(manifest.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: ['claude', 'codex', 'copilot', 'grok', 'antigravity', 'gemini', 'pi', 'opencode', 'cursor'],
  });

  const sparks = readText('.crew/sparks.example.yaml');
  assert.ok(sparks.includes('engine: crew-spark'));
  assert.ok(sparks.includes('persona: edgelord'));
  assert.ok(sparks.includes('delta_only: true'));
  assert.ok(!/crew cue/i.test(sparks), 'must never brand Crew Spark as Crew Cue');
});

test('agents/*.md, docs, and skills obey CrewFlashMob v0.8.8 turn-cap floors (>= 500 / >= 350) and zero soft tool-call caps', () => {
  const FLASHMOB_HARD_MAX = 500;
  const FLASHMOB_READONLY_FLOOR = 350;

  const agentFiles = fs
    .readdirSync(p('agents'), { withFileTypes: true })
    .filter((ent) => ent.isFile() && ent.name.endsWith('.md'))
    .map((ent) => `agents/${ent.name}`)
    .sort();
  assert.ok(agentFiles.length >= 2, 'agents/ must contain at least edgelord.md and edgelord-redteam.md');

  const agentCaps = new Map();
  for (const rel of agentFiles) {
    const raw = readText(rel);
    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fmMatch, `${rel} must start with YAML frontmatter`);
    const fm = fmMatch[1];

    const turnMatches = [...fm.matchAll(/^(?:maxTurns|max_turns)\s*:\s*([^\r\n#]+)/gm)];
    assert.strictEqual(turnMatches.length, 1, `${rel} must declare exactly one maxTurns / max_turns frontmatter key`);
    const cap = Number(turnMatches[0][1].trim());
    assert.ok(Number.isInteger(cap), `${rel} maxTurns must be an integer, got: ${turnMatches[0][1].trim()}`);

    const isReadOnly = /^\s*permissionMode\s*:\s*plan\b/m.test(fm);
    const isAuditOrPrimary = /(?:edgelord\.md|edgelord-redteam\.md)$/.test(rel) || /\baudit(?:or)?\b/i.test(fm);
    const requiredFloor = isAuditOrPrimary || !isReadOnly ? FLASHMOB_HARD_MAX : FLASHMOB_READONLY_FLOOR;

    assert.ok(
      cap >= requiredFloor,
      `${rel} maxTurns=${cap} is below CrewFlashMob v0.8.8 floor (>= ${requiredFloor})`
    );
    agentCaps.set(rel, cap);
  }

  assert.ok(
    agentCaps.get('agents/edgelord.md') >= FLASHMOB_HARD_MAX,
    'agents/edgelord.md must be >= 500 (CrewFlashMob v0.8.8 hardMax)'
  );
  assert.ok(
    agentCaps.get('agents/edgelord-redteam.md') >= FLASHMOB_READONLY_FLOOR &&
      agentCaps.get('agents/edgelord-redteam.md') >= FLASHMOB_HARD_MAX,
    'agents/edgelord-redteam.md must be >= 500 (CrewFlashMob v0.8.8 hardMax for audit agents)'
  );

  // Docs must not advertise stale low turn caps and must match agent frontmatter.
  for (const docRel of ['README.md', 'SPEC.md']) {
    const doc = readText(docRel);
    for (const m of doc.matchAll(/\b(?:maxTurns|max_turns)\s*[:=]\s*(\d+)\b/g)) {
      const documented = Number(m[1]);
      assert.ok(
        documented >= FLASHMOB_HARD_MAX,
        `${docRel} documents stale turn cap "${m[0]}" below CrewFlashMob v0.8.8 floor (${FLASHMOB_HARD_MAX})`
      );
    }
  }
  const readme = readText('README.md');
  assert.ok(
    readme.includes(`maxTurns: ${agentCaps.get('agents/edgelord.md')}`),
    'README.md must reflect agents/edgelord.md maxTurns'
  );
  assert.ok(
    readme.includes(`maxTurns: ${agentCaps.get('agents/edgelord-redteam.md')}`),
    'README.md must reflect agents/edgelord-redteam.md maxTurns'
  );

  // Skills, agent briefs, and rules must not include soft tool-call caps (e.g., "at most 20 tool calls").
  const skillFiles = fs
    .readdirSync(p('skills'), { withFileTypes: true })
    .filter((ent) => ent.isDirectory())
    .map((ent) => `skills/${ent.name}/SKILL.md`)
    .sort();
  const briefFiles = [...agentFiles, ...skillFiles, 'AGENTS.md', 'rules/edgelord.mdc'];
  const softToolCallCapRe =
    /\b(?:at\s+most|no\s+more\s+than|max(?:imum)?(?:\s+of)?|cap(?:ped)?\s+at|limit(?:ed)?\s+to|<=)\s*\d+\s+tool[- ]?calls?\b|\b\d+\s+tool[- ]?calls?\s+(?:max(?:imum)?|limit|cap)\b/i;

  for (const rel of briefFiles) {
    const text = readText(rel);
    assert.strictEqual(
      softToolCallCapRe.test(text),
      false,
      `${rel} must not contain a soft tool-call cap matching ${softToolCallCapRe}`
    );
  }
});

