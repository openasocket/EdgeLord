'use strict';
// SessionStart: load the EdgeLord ruleset for this session's level and active persona (ron|ronica),
// inject .edgelord.json campaign summary, priority [ext]->[int] bridge targets from .neckbeard.json,
// and active 5-Character Crew peer summary.

const { readInput, readLevel, writeLevel, defaultPersona, emitContext, rules } = require('./lib');
const { readEdgelordConfig, syncTelemetryWorkspace, formatEdgelordContext } = require('./campaign');

(async () => {
  const input = await readInput();
  const level = readLevel(input.session_id);
  try { writeLevel(input.session_id, level); } catch { /* state is best-effort */ }
  if (level === 'off') return;

  const cwd = input.cwd || process.cwd();
  try { syncTelemetryWorkspace(cwd); } catch { /* best-effort */ }
  const cfg = readEdgelordConfig(cwd);
  const persona = (cfg && cfg.persona) || defaultPersona();
  let text = rules(level, persona);

  try {
    const ctx = formatEdgelordContext(cwd);
    if (ctx) text += '\n\n' + ctx;
  } catch { /* best-effort */ }

  emitContext('SessionStart', text);
})().finally(() => setTimeout(() => process.exit(0), 0));
