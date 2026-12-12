'use strict';
const _act = require('./activation');
// SessionStart: load EdgeLord ruleset for this session's level and active persona (ron|ronica).
// In Multi-Peer Ensemble mode (default lazy loading; CREW_EAGER_LOAD=1 for upfront):
//   - Only the elected Ensemble Leader emits a compact Crew Roster Index (~250 tokens).
//   - Non-leader peers defer (0 bytes) and hydrate on demand via UserPromptSubmit when relevant.
// In Singleton mode (or CREW_SOLO_PERSONA=edgelord), loads immediately.

const { readInput, readLevel, writeLevel, defaultPersona, stateDir, emitContext, rules, defaultLevel } = require('./lib');
const {
  detectCrewEnsemble,
  formatEnsembleRules,
  shouldDeferSessionStart,
  formatEnsembleRosterIndex,
  markPersonaHydrated,
} = require('./ensemble');
const { readEdgelordConfig, syncTelemetryWorkspace, formatEdgelordContext } = require('./campaign');
const { formatCompactMemoryDigest } = require('./memory');
const { formatToolingContext } = require('./tooling');
const { maybeSpawnBackgroundUpdateCheck } = require('../lib/auto-update');

function buildFullEdgelordContext(input = {}, env = process.env, ensembleInfoOverride = null, levelOverride = null) {
  const safeInput = input || {};
  const safeEnv = env || process.env;
  const level = levelOverride || readLevel(safeInput.session_id, safeEnv);
  if (level === 'off') return '';

  const cwd = safeInput.cwd || process.cwd();
  const cfg = readEdgelordConfig(cwd);
  const persona = (cfg && cfg.persona) || defaultPersona(safeEnv);
  const ensembleInfo = ensembleInfoOverride || detectCrewEnsemble('edgelord', cwd, safeEnv);
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);

  try {
    const ctx = formatEdgelordContext(cwd, safeEnv, { includeCrew: ensembleInfo.isEnsembleLeader });
    if (ctx) text += '\n\n' + ctx;
  } catch { /* best-effort */ }

  try {
    const toolingCtx = formatToolingContext(cwd, safeEnv);
    if (toolingCtx) text += '\n' + toolingCtx;
  } catch { /* best-effort */ }

  try {
    const memDigest = formatCompactMemoryDigest(cwd, {}, safeEnv);
    if (memDigest) text += '\n\n' + memDigest;
  } catch { /* best-effort */ }

  return text;
}

module.exports = { buildFullEdgelordContext, buildFullContext: buildFullEdgelordContext };

if (require.main === module) {
  (async () => {
    const input = await readInput();
    try {
      const explicitHarness =
        input && typeof input.harness === 'string' && input.harness.trim()
          ? input.harness.trim()
          : null;
      maybeSpawnBackgroundUpdateCheck({ env: process.env, harness: explicitHarness });
    } catch { /* best-effort; zero stdout, never block SessionStart */ }
    const sessionId = input.session_id || input.sessionId || '';
    const cwd = input.cwd || process.cwd();
    const act = _act.resolveActivation('edgelord', sessionId, process.env, {
      personaStateDir: typeof stateDir === 'function' ? stateDir() : null,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!act.active) return;
    const level = act.level;
    try { writeLevel(sessionId, level); } catch { /* best-effort */ }
    try { syncTelemetryWorkspace(cwd); } catch { /* best-effort */ }
    const ensembleInfo = detectCrewEnsemble('edgelord', cwd, process.env);
    if (act.mode === 'crew') {
      if (ensembleInfo.isEnsembleLeader || (ensembleInfo.installedPeers && ensembleInfo.installedPeers.length <= 1)) {
        let roster = _act.formatCrewRosterBanner(ensembleInfo, level);
        try {
          const ctx = formatEdgelordContext(cwd, process.env, { includeCrew: true });
          const peersLine = ctx && ctx.split('\n').find((l) => l.includes('Crew Peers [active]'));
          if (peersLine) roster += '\n' + peersLine;
        } catch { /* best-effort */ }
        if (roster) emitContext('SessionStart', roster);
      }
      return;
    }
    if (shouldDeferSessionStart(ensembleInfo, process.env) && act.mode !== 'orchestrated' && act.mode !== 'persona' && act.mode !== 'env') {
      if (ensembleInfo.isEnsembleLeader) {
        const roster = formatEnsembleRosterIndex(ensembleInfo);
        if (roster) emitContext('SessionStart', roster);
      }
      return;
    }
    const text = buildFullEdgelordContext(input, process.env, ensembleInfo, level);
    _act.markHydrated('edgelord', sessionId, typeof stateDir === 'function' ? stateDir() : null);
    markPersonaHydrated('edgelord', sessionId, stateDir());
    if (text) emitContext('SessionStart', text);
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
