'use strict';
// SessionStart: load EdgeLord ruleset for this session's level and active persona (ron|ronica),
// apply Singleton vs. Multi-Peer Ensemble coexistence (dynamic §4.5 registry + 13-persona fallback),
// inject compact .edgelord.json digest, priority [ext]->[int] bridges, Crew peer summary (if Ensemble Leader),
// and compact <= 800-token $CREW_CONFIG_DIR 3-Tier Memory digest (empty when unpopulated).

const { readInput, readLevel, writeLevel, defaultPersona, emitContext, rules } = require('./lib');
const { detectCrewEnsemble, formatEnsembleRules } = require('./ensemble');
const { readEdgelordConfig, syncTelemetryWorkspace, formatEdgelordContext } = require('./campaign');
const { formatCompactMemoryDigest } = require('./memory');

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

  try {
    const memDigest = formatCompactMemoryDigest(cwd, {}, process.env);
    if (memDigest) text += '\n\n' + memDigest;
  } catch { /* best-effort */ }

  emitContext('SessionStart', text);
})().finally(() => setTimeout(() => process.exit(0), 0));
