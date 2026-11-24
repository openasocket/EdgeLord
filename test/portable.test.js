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

test('8-harness manifest parity and hook split', () => {
  assert.strictEqual(fs.existsSync(p('hooks/hooks.json')), false);
  assert.strictEqual(fs.existsSync(p('hooks/claude-hooks.json')), true);

  const claudePlugin = readJson('.claude-plugin/plugin.json');
  const codexPlugin = readJson('.codex-plugin/plugin.json');
  assert.ok(Array.isArray(claudePlugin.hooks) && claudePlugin.hooks.some((h) => h.includes('hooks/claude-hooks.json')));
  assert.ok(typeof codexPlugin.hooks === 'string' && codexPlugin.hooks.includes('hooks/claude-hooks.json'));

  for (const manifest of ['plugin.json', 'skills/plugin.json', '.github/plugin/plugin.json']) {
    assert.strictEqual('hooks' in readJson(manifest), false, `${manifest} must not have a hooks key`);
  }

  const grokMarketplace = readJson('.grok-plugin/marketplace.json');
  assert.strictEqual(grokMarketplace.plugins[0].source, './skills');

  const geminiExt = readJson('gemini-extension.json');
  assert.strictEqual(geminiExt.contextFileName, 'AGENTS.md');
});

test('required SPEC.md repository layout exists', () => {
  for (const required of [
    'AGENTS.md',
    'README.md',
    'LICENSE',
    'SPEC.md',
    'CREW_PROTOCOL.md',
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
    'skills/plugin.json',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-gain/SKILL.md',
    'hooks/claude-hooks.json',
    'hooks/lib.js',
    'hooks/ensemble.js',
    'hooks/corpus.js',
    'hooks/campaign.js',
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
  ]) {
    assert.strictEqual(fs.existsSync(p(required)), true, `${required} must exist`);
  }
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
  ]) {
    assert.ok(agents.includes(requiredPhrase), `AGENTS.md missing required phrase: ${requiredPhrase}`);
  }
});

test('shared pitch across all 8-harness manifests and zero local paths', () => {
  assert.strictEqual(readJson('package.json').description, PITCH);
  assert.strictEqual(readJson('plugin.json').description, PITCH);
  assert.strictEqual(readJson('skills/plugin.json').description, PITCH);
  assert.strictEqual(readJson('gemini-extension.json').description, PITCH);
  assert.strictEqual(readJson('.claude-plugin/plugin.json').description, PITCH);
  const claudeMp = readJson('.claude-plugin/marketplace.json');
  assert.strictEqual(claudeMp.description, PITCH);
  assert.strictEqual(claudeMp.plugins[0].description, PITCH);
  assert.strictEqual(readJson('.codex-plugin/plugin.json').description, PITCH);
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
    'package.json',
    'plugin.json',
    'gemini-extension.json',
    '.edgelord.json',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-gain/SKILL.md',
    'agents/edgelord.md',
    'agents/edgelord-redteam.md',
  ];
  const localPathRe = new RegExp('/' + '(?:Users|home)/dr3');
  for (const rel of trackedFiles) {
    const content = readText(rel);
    assert.ok(!localPathRe.test(content), `${rel} must not contain local user home directory paths`);
    assert.ok(!content.includes('dev-' + 'shit'), `${rel} must not contain local workspace directory names`);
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
    'SPEC.md',
    'CREW_PROTOCOL.md',
    '.github/copilot-instructions.md',
    'skills/edgelord/SKILL.md',
    'skills/edgelord-fuzz/SKILL.md',
    'skills/edgelord-chaos/SKILL.md',
    'skills/edgelord-redteam/SKILL.md',
    'skills/edgelord-gain/SKILL.md',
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

