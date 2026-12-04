'use strict';
const _act = require('./activation');
// UserPromptSubmit for EdgeLord (Ruckus Ronnie: Ruckus Ron / Ruckus Ronica):
//   - "/edgelord <level>", "/ruckus <level>", "/ronnie <level>", "$edgelord <level>", "@edgelord <level>", and "stop edgelord"
//   - "/edgelord persona [ron|ronica]" toggles between Ruckus Ron and Ruckus Ronica
//   - "/edgelord target [boundary]" views or sets priority [ext]->[int] red-team target boundary
//   - "/edgelord corpus [category]" previews built-in hostile payload vectors
//   - "/edgelord share [on|off]" toggles git sharing of .edgelord.json
//   - "/edgelord crew" displays 5-Character Crew status and active faults

const {
  readInput,
  readLevel,
  writeLevel,
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  DEFAULT_PERSONA,
  stateDir,
  emitContext,
  rules,
  defaultLevel,
} = require('./lib');
const {
  detectCrewEnsemble,
  shouldDeferSessionStart,
  matchesPersonaIntent,
  isPersonaHydrated,
  markPersonaHydrated,
  clearPersonaHydrated,
} = require('./ensemble');
const { buildFullEdgelordContext } = require('./session-start');
const {
  readEdgelordConfig,
  writeEdgelordConfig,
  selectBridgeTargets,
  verifyCampaigns,
  formatCrewContext,
  formatEdgelordContext,
} = require('./campaign');
const { getCorpusForCategory, CATEGORIES } = require('./corpus');
const { handleMemoryCommand } = require('./memory');

function parseCommand(prompt) {
  const raw = String(prompt || '').trim();
  const p = raw.toLowerCase();
  if (/^(stop edgelord|edgelord off|ruckus off|ronnie off)\b/.test(p)) return 'off';
  const memBranch = raw.match(/^[/@$](?:edgelord(?::edgelord)?|ruckus|ronnie)-memory(?:\s+([\s\S]+))?$/i);
  if (memBranch) {
    return { action: 'memory', value: (memBranch[1] || 'inspect').trim() };
  }
  if (/^[/@$](?:edgelord(?::edgelord)?|ruckus|ronnie)-(fuzz|chaos|redteam|gain)(?:\s|$)/i.test(raw)) {
    const branchMatch = raw.match(/-(fuzz|chaos|redteam|gain)/i);
    return { action: 'branch', value: branchMatch ? branchMatch[1].toLowerCase() : 'redteam' };
  }
  const m = raw.match(/^[/@$](?:edgelord(?::edgelord)?|ruckus|ronnie)(?:\s+([\s\S]+))?$/i);
  if (!m) return null;
  if (!m[1]) return 'on';
  const rest = m[1].trim();
  const tokens = rest.split(/\s+/);
  const sub = tokens[0].toLowerCase();

  if (tokens.length === 1) {
    if (sub === 'on' || sub === 'enable') return 'on';
    if (sub === 'disable') return 'off';
    if (sub === 'status') return { action: 'status' };
    const lvl = normalizeLevel(sub);
    if (lvl) return lvl;
    const per = normalizePersona(sub);
    if (per) return { action: 'persona', value: per };
    if (sub === 'persona') return { action: 'persona', value: '' };
    if (sub === 'target' || sub === 'targets') return { action: 'target', value: '' };
    if (sub === 'corpus') return { action: 'corpus', value: 'all' };
    if (sub === 'crew') return { action: 'crew' };
    if (sub === 'verify') return { action: 'verify' };
    if (sub === 'share') return { action: 'share', value: '' };
    if (sub === 'memory') return { action: 'memory', value: 'inspect' };
    return 'unknown';
  }

  if (sub === 'persona') {
    const per = normalizePersona(tokens[1]);
    return per ? { action: 'persona', value: per } : 'unknown';
  }
  if (sub === 'target' || sub === 'targets') {
    return { action: 'target', value: rest.slice(tokens[0].length).trim() };
  }
  if (sub === 'corpus') {
    const cat = tokens[1].toLowerCase();
    return cat === 'all' || Object.prototype.hasOwnProperty.call(CATEGORIES, cat)
      ? { action: 'corpus', value: cat }
      : 'unknown';
  }
  if (sub === 'crew') return { action: 'crew' };
  if (sub === 'verify') return { action: 'verify' };
  if (sub === 'memory') return { action: 'memory', value: rest.slice(tokens[0].length).trim() };
  if (sub === 'share') {
    const mode = tokens[1].toLowerCase();
    return mode === 'on' || mode === 'off' ? { action: 'share', value: mode } : 'unknown';
  }
  const _lvlHead = normalizeLevel(sub);
  if (_lvlHead && _lvlHead !== 'off' && tokens.length >= 2) {
    return { action: 'oneshot', level: _lvlHead, prompt: rest.slice(tokens[0].length).trim() };
  }
  if (tokens.length >= 2) {
    return { action: 'oneshot', prompt: rest };
  }
  return 'unknown';
}

function handleSubcommand(cmd, cwd, env = process.env) {
  if (cmd.action === 'persona') {
    const cfg = readEdgelordConfig(cwd);
    if (!cmd.value) {
      const cur = (cfg && cfg.persona) || DEFAULT_PERSONA;
      return `EDGELORD active persona: ${personaDisplayName(cur)} (${cur}). Switch with /edgelord persona ronica|ron. Confirm in one short line.`;
    }
    const saved = writeEdgelordConfig(cwd, { persona: cmd.value });
    return `EDGELORD persona switched to ${personaDisplayName(saved.persona)} (${saved.persona}). Confirm in one short line.\n\n${formatEdgelordContext(cwd)}`;
  }

  if (cmd.action === 'target') {
    if (!cmd.value) {
      const bridges = selectBridgeTargets(cwd);
      const list = bridges.bridges.length
        ? bridges.bridges.join(', ')
        : [...bridges.ingress, ...bridges.internalSinks].slice(0, 6).join(', ') || 'none mapped yet (run /neckbeard map or specify /edgelord target <file->sink>)';
      return `EDGELORD priority [ext]->[int] bridge targets: ${list}.\n\n${formatEdgelordContext(cwd)}`;
    }
    const saved = writeEdgelordConfig(cwd, { activeTarget: cmd.value });
    return `EDGELORD active target boundary locked (${saved.shared ? '.edgelord.json, shared' : 'local'}): "${saved.activeTarget}". Confirm in one short line.\n\n${formatEdgelordContext(cwd)}`;
  }

  if (cmd.action === 'corpus') {
    const corpus = getCorpusForCategory(cmd.value);
    const summary = Array.isArray(corpus)
      ? `${cmd.value} (${corpus.length} vectors): ${corpus.slice(0, 3).map((v) => (typeof v === 'string' ? v : JSON.stringify(v))).join(' | ')}`
      : Object.entries(corpus).map(([k, arr]) => `${k}:${arr.length}`).join(', ');
    return `EDGELORD Hostile Payload Corpus [${cmd.value}]: ${summary}. Use these concrete vectors in ephemeral os.tmpdir() tests.`;
  }

  if (cmd.action === 'crew') {
    const crewSummary = formatCrewContext(cwd) || 'No sibling Crew stores (.headhoncho.json, .rainmaker.json, .propellerhead.json, .neckbeard.json, .hipster.json, .infrasmith.json, .storyteller.json, .cloutchaser.json, .userchamp.json, .redline.json, .measureup.json, .dealmaker.json) initialized in this workspace yet.';
    return `EDGELORD (Ruckus Ron / Ruckus Ronica) 13-Persona Crew Universe Status:\n${crewSummary}\n\n${formatEdgelordContext(cwd)}`;
  }

  if (cmd.action === 'verify') {
    const report = verifyCampaigns(cwd, env);
    const hardBlockNote = report.hardBlockIds && report.hardBlockIds.length > 0
      ? ` [INV-LLM-07 HARD-BLOCK: ${report.hardBlockIds.join(', ')} reached 3-round cap — emit 1 hard-block [CREW-PUSHBACK] card and hold release]`
      : '';
    return `EDGELORD fault verification complete: ${report.resolved}/${report.checked} open fault(s) resolved (${report.openFaults} remaining, ${report.inboxResolved} inbox entry/entries marked resolved).${hardBlockNote}\n\n${formatEdgelordContext(cwd, env)}`;
  }

  if (cmd.action === 'share') {
    if (!cmd.value) {
      const cfg = readEdgelordConfig(cwd);
      const shared = !cfg || cfg.shared !== false;
      return `EDGELORD sharing is currently ${shared ? 'ON (stored in .edgelord.json for git commit)' : 'OFF (stored locally in ~/.config/edgelord/projects/ and excluded via .git/info/exclude)'}. Toggle with /edgelord share on|off. Confirm in one short line.`;
    }
    const shared = cmd.value === 'on';
    writeEdgelordConfig(cwd, { shared });
    return shared
      ? `EDGELORD sharing enabled: sanitized red-team campaigns written to .edgelord.json (ready to commit to git). Confirm in one short line.\n\n${formatEdgelordContext(cwd)}`
      : 'EDGELORD sharing disabled: .edgelord.json moved to local storage (~/.config/edgelord/projects/) and added to .git/info/exclude. Confirm in one short line.';
  }

  if (cmd.action === 'memory') {
    return handleMemoryCommand(cmd.value || 'inspect', cwd, env);
  }

  if (cmd.action === 'branch') {
    return `EDGELORD branch /edgelord-${cmd.value} activated.\n\n${formatEdgelordContext(cwd)}`;
  }

  return '';
}


function _buildActivationFullContext(input, env, ensembleInfo, level) {
  try {
    const ss = require('./session-start');
    if (typeof ss.buildFullContext === 'function') {
      const out = ss.buildFullContext(input, env, ensembleInfo, level);
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
    if (typeof ss.buildSessionStartContext === 'function') {
      const out = ss.buildSessionStartContext(input, { ...(env || process.env), EDGELORD_LEVEL: level });
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
    if (typeof ss.buildSessionContext === 'function') {
      const out = ss.buildSessionContext(input, { ...(env || process.env), EDGELORD_LEVEL: level });
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
  } catch { /* fallback to rules */ }
  try {
    return typeof formatEnsembleRules === 'function'
      ? formatEnsembleRules(rules(level), ensembleInfo)
      : rules(level);
  } catch {
    return '';
  }
}

function _handleActivatedPrompt(input, env = process.env) {
  const safeInput = input && typeof input === 'object' ? input : {};
  const safeEnv = env || process.env;
  const promptText = String(safeInput.prompt || '');
  const sessionId = safeInput.session_id || safeInput.sessionId || '';
  const cwd = safeInput.cwd || process.cwd();
  const sDir = typeof stateDir === 'function' ? stateDir(safeEnv) : null;
  const ensembleInfo = detectCrewEnsemble('edgelord', cwd, safeEnv);
  const isLeader = Boolean(ensembleInfo.isEnsembleLeader || !ensembleInfo.installedPeers || ensembleInfo.installedPeers.length <= 1);
  const defLvl = (typeof defaultLevel === 'function' && defaultLevel(safeEnv) !== 'off') ? defaultLevel(safeEnv) : 'full';

  // 1. Global /crew on | /crew off | /crew status toggle
  const crewCmd = _act.parseCrewCommand(promptText);
  if (crewCmd) {
    if (crewCmd.crewAction === 'on') {
      const nextLvl = crewCmd.level || defLvl;
      _act.writeCrewSessionState(sessionId, { enabled: true, level: nextLvl }, safeEnv);
      _act.writePersonaSessionState('edgelord', sessionId, { enabled: null, oneShot: false, oneShotLevel: null }, safeEnv, sDir);
      _act.clearHydrated('edgelord', sessionId, sDir);
      try { clearPersonaHydrated('edgelord', sessionId, sDir); } catch { /* best-effort */ }
      try { writeLevel(sessionId, nextLvl, safeEnv); } catch { /* best-effort */ }
      return isLeader ? _act.formatCrewRosterBanner(ensembleInfo, nextLvl) : '';
    }
    if (crewCmd.crewAction === 'off') {
      _act.writeCrewSessionState(sessionId, { enabled: false }, safeEnv);
      _act.writePersonaSessionState('edgelord', sessionId, { enabled: false, level: 'off', oneShot: false, oneShotLevel: null }, safeEnv, sDir);
      _act.clearHydrated('edgelord', sessionId, sDir);
      try { clearPersonaHydrated('edgelord', sessionId, sDir); } catch { /* best-effort */ }
      try { writeLevel(sessionId, 'off', safeEnv); } catch { /* best-effort */ }
      return isLeader
        ? 'CREW MODE OFF for this session. All personas returned to standby (use /<persona> <prompt> for one-shot tasks, /<persona> on to enable one persona, or /crew on to re-enable Crew). Confirm in one short line.'
        : '';
    }
    if (crewCmd.crewAction === 'status') {
      return isLeader ? _act.formatCrewStatusBanner(ensembleInfo, sessionId, safeEnv) : '';
    }
  }

  const cmd = parseCommand(promptText);
  const actBefore = _act.resolveActivation('edgelord', sessionId, safeEnv, {
    personaStateDir: sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });

  // 2. Ordinary prompt (no /<persona> command)
  if (!cmd) {
    if (_act.isPersonaBranchSlash('edgelord', ["ruckus","ronnie","ronica","ron"], promptText)) {
      _act.writePersonaSessionState('edgelord', sessionId, { oneShot: true, oneShotLevel: actBefore.active ? actBefore.level : defLvl }, safeEnv, sDir);
      return '';
    }
    _act.clearPersonaOneShot('edgelord', sessionId, safeEnv, sDir);
    const act = _act.resolveActivation('edgelord', sessionId, safeEnv, {
      personaStateDir: sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!act.active) return '';
    if ((act.mode === 'crew' || act.mode === 'persona') && !_act.isHydrated('edgelord', sessionId, sDir) && _act.matchesPersonaRelevance('edgelord', promptText)) {
      _act.markHydrated('edgelord', sessionId, sDir);
      return _buildActivationFullContext(safeInput, safeEnv, ensembleInfo, act.level);
    }
    return '';
  }

  // 3. One-shot ("onesie-twosie") task invocation: /<id> <prompt>
  if (typeof cmd === 'object' && cmd.action === 'oneshot') {
    const oneLevel = cmd.level || (actBefore.active ? actBefore.level : defLvl);
    _act.writePersonaSessionState('edgelord', sessionId, { oneShot: true, oneShotLevel: oneLevel }, safeEnv, sDir);
    const fullCtx = _buildActivationFullContext(safeInput, safeEnv, ensembleInfo, oneLevel);
    return _act.formatOneShotHeader('EdgeLord', 'edgelord', oneLevel) + (fullCtx ? '\n\n' + fullCtx : '');
  }

  // 4. Status query: /<id> status
  if (typeof cmd === 'object' && cmd.action === 'status') {
    return _act.formatPersonaStatusLine('EdgeLord', 'edgelord', actBefore);
  }

  // 5. Known subcommands (map, load, memory, triage, verify, persona, share, branch, etc.)
  if (typeof cmd === 'object' && cmd.action) {
    if (
      cmd.action === 'branch' ||
      cmd.action === 'memory' ||
      _act.isPersonaBranchSlash('edgelord', ['ruckus', 'ronnie', 'ronica', 'ron'], promptText)
    ) {
      const oneLevel = actBefore.active ? actBefore.level : defLvl;
      _act.writePersonaSessionState('edgelord', sessionId, { oneShot: true, oneShotLevel: oneLevel }, safeEnv, sDir);
    }
    return null; // delegate to native main() subcommand handler
  }

  // 6. Explicit enable / disable / level switch
  if (cmd === 'off') {
    _act.writePersonaSessionState('edgelord', sessionId, { enabled: false, level: 'off', oneShot: false }, safeEnv, sDir);
    _act.clearHydrated('edgelord', sessionId, sDir);
    try { writeLevel(sessionId, 'off', safeEnv); } catch { /* best-effort */ }
    return 'EDGELORD MODE OFF for this session (returned to standby). Confirm in one short line.';
  }
  if (cmd === 'on' || cmd === 'lite' || cmd === 'full' || cmd === 'paranoid') {
    const curLvl = actBefore.active ? actBefore.level : defLvl;
    const next = cmd === 'on' ? curLvl : cmd;
    _act.writePersonaSessionState('edgelord', sessionId, { enabled: true, level: next, oneShot: false }, safeEnv, sDir);
    _act.markHydrated('edgelord', sessionId, sDir);
    try { writeLevel(sessionId, next, safeEnv); } catch { /* best-effort */ }
    return null; // delegate to native main() to emit persona-flavored level confirmation + rules
  }

  return null;
}

async function main() {
  const input = await readInput();
  const _activatedOut = _handleActivatedPrompt(input, process.env);
  if (_activatedOut !== null) {
    if (_activatedOut) emitContext('UserPromptSubmit', _activatedOut);
    return;
  }
  const cmd = parseCommand(input.prompt);
  const id = input.session_id;
  const cwd = input.cwd || process.cwd();
  const current = readLevel(id);
  const sDir = stateDir();

  if (!cmd) {
    if (current === 'off') return;
    const ensembleInfo = detectCrewEnsemble('edgelord', cwd, process.env);
    if (
      shouldDeferSessionStart(ensembleInfo, process.env) &&
      !isPersonaHydrated('edgelord', id, sDir) &&
      matchesPersonaIntent('edgelord', input.prompt)
    ) {
      markPersonaHydrated('edgelord', id, sDir);
      const hydrated = buildFullEdgelordContext(input, process.env, ensembleInfo, current);
      if (hydrated) emitContext('UserPromptSubmit', hydrated);
    }
    return;
  }

  const cfg = readEdgelordConfig(cwd);
  const persona = (cfg && cfg.persona) || DEFAULT_PERSONA;

  if (typeof cmd === 'object' && cmd.action) {
    markPersonaHydrated('edgelord', id, sDir);
    emitContext('UserPromptSubmit', handleSubcommand(cmd, cwd));
    return;
  }

  if (cmd === 'unknown') {
    emitContext(
      'UserPromptSubmit',
      `EDGELORD: unknown command or level. Use lite, full, paranoid, off, persona ron|ronica, target <boundary>, corpus [path|proto|script|shell|sql|prompt|idor], verify, share on|off, or crew. Level stays ${current}.`
    );
    return;
  }

  const next = cmd === 'on' ? (current === 'off' ? 'full' : current) : cmd;
  writeLevel(id, next);
  if (next === 'off') {
    clearPersonaHydrated('edgelord', id, sDir);
  } else {
    markPersonaHydrated('edgelord', id, sDir);
  }
  emitContext(
    'UserPromptSubmit',
    next === 'off'
      ? 'EDGELORD MODE OFF for this session. Confirm in one short line.'
      : `EDGELORD level is now ${next} (${personaDisplayName(persona)}). Confirm in one short line.\n\n${rules(next, persona)}`
  );
}

module.exports = { parseCommand, handleSubcommand };

if (require.main === module) main().finally(() => setTimeout(() => process.exit(0), 0));
