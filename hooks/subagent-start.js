'use strict';
// SubagentStart: hand spawned subagents the EdgeLord ruleset, active persona,
// priority [ext]->[int] bridge targets, and Crew peer invariants.
// EDGELORD_SUBAGENTS=0 turns this off.

const { readInput, readLevel, defaultPersona, emitContext, rules } = require('./lib');
const { readEdgelordConfig, formatEdgelordContext } = require('./campaign');

(async () => {
  if (process.env.EDGELORD_SUBAGENTS === '0') return;
  const input = await readInput();
  const level = readLevel(input.session_id);
  if (level === 'off') return;

  const cwd = input.cwd || process.cwd();
  const cfg = readEdgelordConfig(cwd);
  const persona = (cfg && cfg.persona) || defaultPersona();
  let text = rules(level, persona);

  try {
    const ctx = formatEdgelordContext(cwd);
    if (ctx) text += '\n\n' + ctx;
  } catch { /* best-effort */ }

  emitContext('SubagentStart', text);
})().finally(() => setTimeout(() => process.exit(0), 0));
