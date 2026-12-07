'use strict';
// Reversible Antigravity 1x skills vs 4x custom-agents mode helper.
// Zero external dependencies, pure Node stdlib, fail-closed symlink checks, atomic GEMINI.md & manifest updates.

const fs = require('fs');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  writeAtomicNoFollow,
  parsePlainJsonObject,
  copyTreeSafe,
} = require('../lib/fs-safe');

const MAX_MANIFEST_BYTES = 256 * 1024;
const MAX_GEMINI_MD_BYTES = 1024 * 1024;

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
  const st = assertNotSymlinkIfExists(targetPath, label);
  if (!st) return null;
  if (expectedType === 'dir' && !st.isDirectory()) {
    throw new Error(`Expected directory at ${label}: ${targetPath}`);
  }
  if (expectedType === 'file' && !st.isFile()) {
    throw new Error(`Expected regular file at ${label}: ${targetPath}`);
  }
  return st;
}

function syncPluginManifestAgentsField(pluginDir, normalizedMode, agentsExistsNow) {
  const targets = [
    { rel: 'plugin.json', parentRel: null },
    { rel: path.join('.cursor-plugin', 'plugin.json'), parentRel: '.cursor-plugin' },
  ];

  let anyChanged = false;
  for (const { rel, parentRel } of targets) {
    if (parentRel) {
      const parentPath = path.join(pluginDir, parentRel);
      const parentStat = assertRealOrMissing(parentPath, 'dir', `Antigravity plugin ${parentRel}`);
      if (!parentStat) continue;
    }

    const manifestPath = path.join(pluginDir, rel);
    const manifestStat = assertRealOrMissing(manifestPath, 'file', `Antigravity plugin ${rel}`);
    if (!manifestStat) continue;

    const raw = readRegularFileBounded(
      manifestPath,
      MAX_MANIFEST_BYTES,
      `Antigravity plugin ${rel}`,
      pluginDir
    );
    const manifest = parsePlainJsonObject(raw, `Antigravity plugin ${rel}`);

    if (normalizedMode === 'skills') {
      if (!agentsExistsNow && Object.prototype.hasOwnProperty.call(manifest, 'agents')) {
        delete manifest.agents;
        writeAtomicNoFollow(
          manifestPath,
          JSON.stringify(manifest, null, 2) + '\n',
          `Antigravity plugin ${rel}`,
          0o644,
          pluginDir
        );
        anyChanged = true;
      }
    } else if (agentsExistsNow && manifest.agents !== './agents') {
      manifest.agents = './agents';
      writeAtomicNoFollow(
        manifestPath,
        JSON.stringify(manifest, null, 2) + '\n',
        `Antigravity plugin ${rel}`,
        0o644,
        pluginDir
      );
      anyChanged = true;
    }
  }

  return anyChanged;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills', stopDirOrOptions = null) {
  if (typeof pluginDir !== 'string' || !pluginDir.trim()) {
    throw new Error('Invalid Antigravity pluginDir: expected non-empty path');
  }
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const stopDir =
    typeof stopDirOrOptions === 'string'
      ? stopDirOrOptions
      : stopDirOrOptions && typeof stopDirOrOptions === 'object' && typeof stopDirOrOptions.stopDir === 'string'
        ? stopDirOrOptions.stopDir
        : null;

  assertNoAncestorSymlinks(pluginDir, 'Antigravity plugin dir', stopDir);
  const pluginStat = assertRealOrMissing(pluginDir, 'dir', 'Antigravity plugin dir');
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');
  const agentsStat = assertRealOrMissing(agentsDir, 'dir', 'Antigravity plugin agents');
  const disabledStat = assertRealOrMissing(disabledDir, 'dir', 'Antigravity plugin agents.disabled');

  if (!pluginStat) {
    return { mode: normalized, changed: false, activeDir: null };
  }

  assertNoSymlinksInTree(agentsDir, 'Antigravity plugin agents');
  assertNoSymlinksInTree(disabledDir, 'Antigravity plugin agents.disabled');

  let changed = false;
  let activeDir = null;
  let agentsExistsNow = Boolean(agentsStat && agentsStat.isDirectory());

  if (normalized === 'skills') {
    if (agentsStat && agentsStat.isDirectory()) {
      if (!disabledStat) {
        fs.renameSync(agentsDir, disabledDir);
      } else {
        copyTreeSafe(agentsDir, disabledDir, 'Antigravity plugin agents.disabled', pluginDir);
        fs.rmSync(agentsDir, { recursive: true, force: true });
      }
      changed = true;
      agentsExistsNow = false;
      activeDir = disabledDir;
    } else {
      activeDir = disabledStat ? disabledDir : null;
    }
  } else {
    if (disabledStat && disabledStat.isDirectory()) {
      if (!agentsStat) {
        fs.renameSync(disabledDir, agentsDir);
      } else {
        copyTreeSafe(disabledDir, agentsDir, 'Antigravity plugin agents', pluginDir);
        fs.rmSync(disabledDir, { recursive: true, force: true });
      }
      changed = true;
      agentsExistsNow = true;
      activeDir = agentsDir;
    } else {
      activeDir = agentsStat ? agentsDir : null;
    }
  }

  if (syncPluginManifestAgentsField(pluginDir, normalized, agentsExistsNow)) {
    changed = true;
  }

  return { mode: normalized, changed, activeDir };
}

function stripFencedRuleBlock(content) {
  const src = String(content || '');
  let out = '';
  let pos = 0;
  while (pos < src.length) {
    const startIdx = src.indexOf(AGY_RULE_START, pos);
    if (startIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const endIdx = src.indexOf(AGY_RULE_END, startIdx + AGY_RULE_START.length);
    if (endIdx === -1) {
      out += src.slice(pos);
      break;
    }
    let leadStart = startIdx;
    while (leadStart > pos && src.charCodeAt(leadStart - 1) === 10) {
      leadStart -= 1;
    }
    let trailEnd = endIdx + AGY_RULE_END.length;
    while (trailEnd < src.length && src.charCodeAt(trailEnd) === 10) {
      trailEnd += 1;
    }
    out += src.slice(pos, leadStart);
    const hasBefore = out.length > 0;
    const hasAfter = trailEnd < src.length;
    if (hasBefore && hasAfter) {
      out += '\n\n';
    }
    pos = trailEnd;
  }
  const trimmedEnd = out.replace(/(?<!\n)\n+$/, '');
  return trimmedEnd ? `${trimmedEnd}\n` : '';
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  if (typeof home !== 'string' || !home.trim()) {
    throw new Error('Invalid home directory for Antigravity GEMINI.md sync');
  }
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const geminiDir = path.join(home, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');

  assertNoAncestorSymlinks(geminiDir, 'Antigravity .gemini dir', home);
  assertRealOrMissing(geminiDir, 'dir', 'Antigravity .gemini dir');
  const existingStat = assertRealOrMissing(geminiMdPath, 'file', 'Antigravity GEMINI.md');
  const existing = existingStat
    ? readRegularFileBounded(geminiMdPath, MAX_GEMINI_MD_BYTES, 'Antigravity GEMINI.md', home)
    : '';

  if (normalized === 'agents') {
    const hasBlock = existing.includes(AGY_RULE_START) && existing.includes(AGY_RULE_END);
    if (!hasBlock) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    const stripped = stripFencedRuleBlock(existing);
    if (stripped === existing) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    writeAtomicNoFollow(geminiMdPath, stripped, 'Antigravity GEMINI.md', 0o600, home);
    return { mode: 'agents', changed: true, path: geminiMdPath };
  }

  const base = existing.includes(AGY_RULE_START) && existing.includes(AGY_RULE_END)
    ? stripFencedRuleBlock(existing).replace(/(?<!\n)\n+$/, '')
    : existing.replace(/(?<!\n)\n+$/, '');
  const next = base ? `${base}\n\n${AGY_RULE_BODY}\n` : `${AGY_RULE_BODY}\n`;

  if (existingStat && next === existing) {
    return { mode: 'skills', changed: false, path: geminiMdPath };
  }
  writeAtomicNoFollow(geminiMdPath, next, 'Antigravity GEMINI.md', 0o600, home);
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
