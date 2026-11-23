'use strict';
// SessionStart: load the EdgeLord ruleset for this session's level and active persona (ron|ronica),
// apply Option A Singleton vs. Multi-Peer Ensemble coexistence, inject .edgelord.json campaign summary,
// priority [ext]->[int] bridge targets from .neckbeard.json, and Crew peer summary (only if Ensemble Leader).

const { readInput, readLevel, writeLevel, defaultPersona, emitContext, rules } = require('./lib');
const { detectCrewEnsemble, formatEnsembleRules } = require('./ensemble');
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
  const ensembleInfo = detectCrewEnsemble('edgelord', cwd, process.env);
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);

  try {
    const ctx = formatEdgelordContext(cwd, process.env, { includeCrew: ensembleInfo.isEnsembleLeader });
    if (ctx) text += '\n\n' + ctx;
  } catch { /* best-effort */ }

  emitContext('SessionStart', text);
})().finally(() => setTimeout(() => process.exit(0), 0));
