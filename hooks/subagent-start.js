'use strict';
// SubagentStart: hand spawned subagents the EdgeLord ruleset (adapted for Ensemble coexistence when 2+ Crew plugins
// are installed), active persona, priority [ext]->[int] bridge targets, and Crew peer summary (if Ensemble Leader).
// EDGELORD_SUBAGENTS=0 turns this off.

const { readInput, readLevel, defaultPersona, emitContext, rules } = require('./lib');
const { detectCrewEnsemble, formatEnsembleRules } = require('./ensemble');
const { readEdgelordConfig, formatEdgelordContext } = require('./campaign');

(async () => {
  if (process.env.EDGELORD_SUBAGENTS === '0') return;
  const input = await readInput();
  const level = readLevel(input.session_id);
  if (level === 'off') return;

  const cwd = input.cwd || process.cwd();
  const cfg = readEdgelordConfig(cwd);
  const persona = (cfg && cfg.persona) || defaultPersona();
  const ensembleInfo = detectCrewEnsemble('edgelord', cwd, process.env);
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);

  try {
    const ctx = formatEdgelordContext(cwd, process.env, { includeCrew: ensembleInfo.isEnsembleLeader });
    if (ctx) text += '\n\n' + ctx;
  } catch { /* best-effort */ }

  emitContext('SubagentStart', text);
})().finally(() => setTimeout(() => process.exit(0), 0));
