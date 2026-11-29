'use strict';
const _act = require('./activation');
// SubagentStart: inject EdgeLord ruleset only when the spawned subagent matches EdgeLord
// (or in Singleton / CREW_EAGER_LOAD=1 mode). Skips utility subagents (Explore/Plan/research)
// and sibling Crew persona subagents to avoid multi-thousand-token context bloat.
// EDGELORD_SUBAGENTS=0 turns this off completely.

const { readInput, readLevel, defaultPersona, emitContext, rules,   stateDir,
  defaultLevel,
} = require('./lib');
const {
  detectCrewEnsemble,
  formatEnsembleRules,
  formatEnsembleRosterIndex,
  decideSubagentInjection,
} = require('./ensemble');
const { readEdgelordConfig, formatEdgelordContext } = require('./campaign');
const { formatCompactMemoryDigest } = require('./memory');
const { formatToolingContext } = require('./tooling');

(async () => {
  if (process.env.EDGELORD_SUBAGENTS === '0') return;
  const input = await readInput();
  const _sid = input.session_id || input.sessionId || '';
  const _cwd0 = input.cwd || process.cwd();
  const _ens0 = detectCrewEnsemble('edgelord', _cwd0, process.env);
  if (_act.isSubagentUtilityOrSibling('edgelord', input, _ens0)) return;
  const _selfSub = _act.isSubagentTargetingSelf('edgelord', input);
  const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
  const _actRes = _act.resolveActivation('edgelord', _sid, process.env, {
    personaStateDir: _sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });
  if (!_selfSub && !_actRes.active) return;
  const level = _actRes.active ? _actRes.level : (typeof defaultLevel === 'function' && defaultLevel(process.env) !== 'off' ? defaultLevel(process.env) : 'full');
  if (!_selfSub && _actRes.mode === 'crew') {
    if (_ens0.isEnsembleLeader || (_ens0.installedPeers && _ens0.installedPeers.length <= 1)) {
      const roster = _act.formatCrewRosterBanner(_ens0, level);
      if (roster) emitContext('SubagentStart', roster);
    }
    return;
  }

  const cwd = input.cwd || process.cwd();
  const ensembleInfo = detectCrewEnsemble('edgelord', cwd, process.env);
  const mode = decideSubagentInjection('edgelord', input, ensembleInfo, process.env);
  if (mode === 'skip') return;
  if (mode === 'roster') {
    const roster = formatEnsembleRosterIndex(ensembleInfo);
    if (roster) emitContext('SubagentStart', roster);
    return;
  }

  const cfg = readEdgelordConfig(cwd);
  const persona = (cfg && cfg.persona) || defaultPersona();
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);

  try {
    const ctx = formatEdgelordContext(cwd, process.env, { includeCrew: ensembleInfo.isEnsembleLeader });
    if (ctx) text += '\n\n' + ctx;
  } catch { /* best-effort */ }

  try {
    const toolingCtx = formatToolingContext(cwd, process.env);
    if (toolingCtx) text += '\n' + toolingCtx;
  } catch { /* best-effort */ }

  try {
    const memDigest = formatCompactMemoryDigest(cwd, {}, process.env);
    if (memDigest) text += '\n\n' + memDigest;
  } catch { /* best-effort */ }

  emitContext('SubagentStart', text);
})().finally(() => setTimeout(() => process.exit(0), 0));
