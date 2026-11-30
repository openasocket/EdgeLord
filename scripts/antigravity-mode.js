'use strict';
// Reversible Antigravity 1x skills vs 4x custom-agents mode helper.
// Zero external dependencies, pure Node stdlib, fail-closed symlink checks, atomic GEMINI.md updates.

const fs = require('fs');
const path = require('path');

const AGY_RULE_START = '<!-- crew-antigravity-1x:start -->';
const AGY_RULE_END = '<!-- crew-antigravity-1x:end -->';
const AGY_RULE_BODY = `${AGY_RULE_START}
# Antigravity 1x Persona Delegation (avoid 4x custom-agent quota tax)

Antigravity CLI >= 1.5.17 bills custom plugin agents and \`define_subagent\` at **4x** quota per token (default agent, built-in \`research\`/\`self\` subagents, rules, and skills remain **1x**).
- Never call \`define_subagent\` or custom plugin agents on Antigravity.
- For quick single-persona checks, read the persona skill inline from \`~/.gemini/config/plugins/<persona>/skills/<skill>/SKILL.md\`.
- For isolated audits, reviews, or parallel work, delegate via built-in \`research\` (read-only sandbox, 1x) or \`self\` (read/write/commands, 1x) and instruct it to read \`~/.gemini/config/plugins/<persona>/agents.disabled/<role>.md\` or \`skills/<skill>/SKILL.md\`.
- To revert if Google removes the 4x multiplier, re-run with \`--antigravity-mode=agents\` (or \`CREW_ANTIGRAVITY_MODE=agents\`).
${AGY_RULE_END}`;

const SKILLS_ALIASES = new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0']);
const AGENTS_ALIASES = new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1']);

let ruleWriteNonce = 0;

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeAntigravityMode(raw, flagName = '--antigravity-mode', opts = {}) {
  const requireValue = Boolean(opts && opts.requireValue);
  if (raw === undefined || raw === null) {
    if (requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  if (typeof raw !== 'string' && typeof raw !== 'boolean' && typeof raw !== 'number') {
    throw new Error(`Invalid ${flagName}: expected skills or agents`);
  }
  const normalized = String(raw).trim().toLowerCase();
  if (!normalized) {
    if (requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  if (SKILLS_ALIASES.has(normalized)) return 'skills';
  if (AGENTS_ALIASES.has(normalized)) return 'agents';
  throw new Error(`Invalid ${flagName}: expected skills or agents`);
}

function resolveAntigravityMode(options = {}, env = process.env) {
  const safeOptions = options && typeof options === 'object' ? options : {};
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const raw = safeOptions.antigravityMode ?? safeEnv.CREW_ANTIGRAVITY_MODE ?? 'skills';
  return normalizeAntigravityMode(raw, '--antigravity-mode');
}

function assertRealOrMissing(targetPath, expectedType, label) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label}: ${targetPath}`);
  }
  if (expectedType === 'dir' && !st.isDirectory()) {
    throw new Error(`Expected directory at ${label}: ${targetPath}`);
  }
  if (expectedType === 'file' && !st.isFile()) {
    throw new Error(`Expected regular file at ${label}: ${targetPath}`);
  }
  return st;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  if (typeof pluginDir !== 'string' || !pluginDir.trim()) {
    throw new Error('Invalid Antigravity pluginDir: expected non-empty path');
  }
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const pluginStat = assertRealOrMissing(pluginDir, 'dir', 'Antigravity plugin dir');
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');
  const agentsStat = assertRealOrMissing(agentsDir, 'dir', 'Antigravity plugin agents');
  const disabledStat = assertRealOrMissing(disabledDir, 'dir', 'Antigravity plugin agents.disabled');

  if (!pluginStat) {
    return { mode: normalized, changed: false, activeDir: null };
  }

  if (normalized === 'skills') {
    if (agentsStat && agentsStat.isDirectory()) {
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      return { mode: 'skills', changed: true, activeDir: disabledDir };
    }
    return { mode: 'skills', changed: false, activeDir: disabledStat ? disabledDir : null };
  }

  if (disabledStat && disabledStat.isDirectory()) {
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    return { mode: 'agents', changed: true, activeDir: agentsDir };
  }
  return { mode: 'agents', changed: false, activeDir: agentsStat ? agentsDir : null };
}

function stripFencedRuleBlock(content) {
  const startEsc = escapeRegExp(AGY_RULE_START);
  const endEsc = escapeRegExp(AGY_RULE_END);
  const blockRe = new RegExp(`(\\n*)${startEsc}[\\s\\S]*?${endEsc}(\\n*)`, 'g');
  const stripped = content.replace(blockRe, (match, _lead, _trail, offset, full) => {
    const before = full.slice(0, offset);
    const after = full.slice(offset + match.length);
    return before.length > 0 && after.length > 0 ? '\n\n' : '';
  });
  const trimmedEnd = stripped.replace(/\n+$/, '');
  return trimmedEnd ? `${trimmedEnd}\n` : '';
}

function writeFileAtomicSameDir(targetPath, content, label) {
  const dir = path.dirname(targetPath);
  assertRealOrMissing(dir, 'dir', `${label} parent dir`);
  fs.mkdirSync(dir, { recursive: true });
  assertRealOrMissing(dir, 'dir', `${label} parent dir`);
  assertRealOrMissing(targetPath, 'file', label);

  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${Date.now()}-${++ruleWriteNonce}.tmp`
  );
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch { /* best-effort cleanup */ }
    throw err;
  }
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  if (typeof home !== 'string' || !home.trim()) {
    throw new Error('Invalid home directory for Antigravity GEMINI.md sync');
  }
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const geminiDir = path.join(home, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');

  assertRealOrMissing(geminiDir, 'dir', 'Antigravity .gemini dir');
  const existingStat = assertRealOrMissing(geminiMdPath, 'file', 'Antigravity GEMINI.md');
  const existing = existingStat ? fs.readFileSync(geminiMdPath, 'utf8') : '';

  if (normalized === 'agents') {
    const hasBlock = existing.includes(AGY_RULE_START) && existing.includes(AGY_RULE_END);
    if (!hasBlock) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    const stripped = stripFencedRuleBlock(existing);
    if (stripped === existing) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    writeFileAtomicSameDir(geminiMdPath, stripped, 'Antigravity GEMINI.md');
    return { mode: 'agents', changed: true, path: geminiMdPath };
  }

  const base = existing.includes(AGY_RULE_START) && existing.includes(AGY_RULE_END)
    ? stripFencedRuleBlock(existing).replace(/\n+$/, '')
    : existing.replace(/\n+$/, '');
  const next = base ? `${base}\n\n${AGY_RULE_BODY}\n` : `${AGY_RULE_BODY}\n`;

  if (existingStat && next === existing) {
    return { mode: 'skills', changed: false, path: geminiMdPath };
  }
  writeFileAtomicSameDir(geminiMdPath, next, 'Antigravity GEMINI.md');
  return { mode: 'skills', changed: true, path: geminiMdPath };
}

module.exports = {
  AGY_RULE_START,
  AGY_RULE_END,
  AGY_RULE_BODY,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
};
