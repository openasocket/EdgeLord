// EdgeLord native extension for Pi and Oh My Pi (omp).
// Renders live TUI status indicator, registers /edgelord, /ruckus, /ronnie, and branch commands,
// and injects active EdgeLord gates, .edgelord.json campaign summary, and [ext]->[int] bridge targets.

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  LEVELS,
  DEFAULT_LEVEL,
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  defaultLevel,
  defaultPersona,
  readGuardStats,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('../hooks/lib.js');
const {
  readEdgelordConfig,
  writeEdgelordConfig,
  selectBridgeTargets,
  verifyCampaigns,
  formatEdgelordContext,
  formatCrewContext,
} = require('../hooks/campaign.js');
const { formatCompactMemoryDigest, handleMemoryCommand } = require('../hooks/memory.js');

export function parseEdgelordCommand(rawInput, currentLevel = DEFAULT_LEVEL) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) {
    return currentLevel && currentLevel !== 'off'
      ? { type: 'status' }
      : { type: 'set-level', level: DEFAULT_LEVEL };
  }
  const parts = trimmed.split(/\s+/);
  const verb = parts[0].toLowerCase();
  if (verb === 'status') return { type: 'status' };
  if (verb === 'crew') return { type: 'crew' };
  if (verb === 'verify') return { type: 'verify' };
  if (verb === 'memory') return { type: 'memory', value: trimmed.slice(parts[0].length).trim() || 'inspect' };
  if (verb === 'persona') {
    const p = normalizePersona(parts[1]);
    return p ? { type: 'persona', value: p } : { type: 'invalid' };
  }
  if (verb === 'target' || verb === 'targets') {
    return { type: 'target', value: trimmed.slice(parts[0].length).trim() };
  }
  if (verb === 'share') {
    const toggle = (parts[1] || '').toLowerCase();
    return toggle === 'on' || toggle === 'off' ? { type: 'share', value: toggle } : { type: 'invalid' };
  }
  const per = normalizePersona(verb);
  if (per && parts.length === 1) return { type: 'persona', value: per };
  const normalized = normalizeLevel(verb);
  return normalized ? { type: 'set-level', level: normalized } : { type: 'invalid' };
}

export default function registerEdgelordPi(host) {
  let activeLevel = defaultLevel();
  let agentBusy = false;

  function renderStatusStrip(ctx) {
    const ui = ctx?.ui;
    if (!ui?.setStatus) return;
    if (activeLevel === 'off') {
      ui.setStatus('edgelord', undefined);
      return;
    }
    let paint = (_tone, text) => text;
    try {
      if (ui.theme && typeof ui.theme.fg === 'function') paint = (t, s) => ui.theme.fg(t, s);
    } catch {
      return;
    }
    const cfg = readEdgelordConfig(process.cwd());
    const persona = (cfg && cfg.persona) || defaultPersona();
    const dot = agentBusy ? paint('accent', '●') : paint('dim', '○');
    const badge = `${dot} 🧨 ${paint('muted', `edgelord(${persona}):`)} ${paint('text', activeLevel.toUpperCase())}`;
    const guard = readGuardStats();
    const details = [];
    const openFaults = cfg ? Number(cfg.openFaults ?? cfg.openBreaches) || 0 : 0;
    if (cfg && cfg.vectorsFired > 0) details.push(`${cfg.vectorsFired} vec`);
    if (openFaults > 0) details.push(`⚠ ${openFaults} fault${openFaults === 1 ? '' : 's'}`);
    if (guard && guard.total > 0) details.push(`🛡️ ${guard.total} blocked`);
    const suffix = details.length ? paint('muted', ` · ${details.join(' · ')}`) : '';
    ui.setStatus('edgelord', badge + suffix);
  }

  const commandSpec = {
    description: 'Configure EdgeLord level (lite|full|paranoid|off), persona (ron|ronica), target boundary, or git sharing',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return [...LEVELS, 'ultra', 'off', 'status', 'persona ron', 'persona ronica', 'target ', 'verify', 'crew', 'share on', 'share off']
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const cmd = parseEdgelordCommand(args, activeLevel);
      if (cmd.type === 'status') {
        const cfg = readEdgelordConfig(process.cwd());
        const persona = (cfg && cfg.persona) || defaultPersona();
        const openFaults = cfg ? Number(cfg.openFaults ?? cfg.openBreaches) || 0 : 0;
        ctx?.ui?.notify?.(
          `EdgeLord [${activeLevel}] • ${personaDisplayName(persona)} • vectors: ${(cfg && cfg.vectorsFired) || 0} • open faults: ${openFaults}`,
          'info'
        );
        return;
      }
      if (cmd.type === 'set-level') {
        activeLevel = cmd.level;
        host.appendEntry?.('edgelord-level', { level: activeLevel });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`EdgeLord level switched to ${activeLevel}.`, 'info');
        return;
      }
      if (cmd.type === 'persona') {
        const saved = writeEdgelordConfig(process.cwd(), { persona: cmd.value });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`EdgeLord persona switched to ${personaDisplayName(saved.persona)}.`, 'info');
        return;
      }
      if (cmd.type === 'target') {
        if (!cmd.value) {
          const targets = selectBridgeTargets(process.cwd());
          ctx?.ui?.notify?.(`Priority [ext]->[int] bridges: ${targets.bridges.join(', ') || 'none mapped'}`, 'info');
          return;
        }
        const saved = writeEdgelordConfig(process.cwd(), { activeTarget: cmd.value });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`EdgeLord target locked: ${saved.activeTarget}`, 'info');
        return;
      }
      if (cmd.type === 'crew') {
        ctx?.ui?.notify?.(formatCrewContext(process.cwd()) || 'No sibling Crew stores found.', 'info');
        return;
      }
      if (cmd.type === 'verify') {
        const report = verifyCampaigns(process.cwd());
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(
          `EdgeLord verify: ${report.resolved}/${report.checked} open fault(s) resolved (${report.openFaults} remaining).`,
          'info'
        );
        return;
      }
      if (cmd.type === 'memory') {
        ctx?.ui?.notify?.(handleMemoryCommand(cmd.value, process.cwd(), process.env), 'info');
        return;
      }
      if (cmd.type === 'share') {
        const shared = cmd.value === 'on';
        writeEdgelordConfig(process.cwd(), { shared });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`Git sharing of .edgelord.json ${shared ? 'enabled' : 'disabled (moved local)'}.`, 'info');
        return;
      }
      ctx?.ui?.notify?.('Usage: /edgelord [lite|full|paranoid|off|persona ron|ronica|target <boundary>|verify|crew|memory|share on|off]', 'warning');
    },
  };

  for (const mainCmd of ['edgelord', 'ruckus', 'ronnie']) {
    host.registerCommand(mainCmd, commandSpec);
  }

  for (const skillCmd of ['edgelord-fuzz', 'edgelord-chaos', 'edgelord-redteam', 'edgelord-gain', 'edgelord-memory']) {
    host.registerCommand(skillCmd, {
      description: `Run /skill:${skillCmd}`,
      handler: (args, ctx) => {
        const trimmed = String(args || '').trim();
        const prompt = trimmed ? `/skill:${skillCmd} ${trimmed}` : `/skill:${skillCmd}`;
        if (ctx?.isIdle?.() === false) {
          host.sendUserMessage(prompt, { expandPromptTemplates: true, deliverAs: 'followUp' });
        } else {
          host.sendUserMessage(prompt, { expandPromptTemplates: true });
        }
      },
    });
  }

  host.on('session_start', async (_evt, ctx) => {
    activeLevel = defaultLevel();
    renderStatusStrip(ctx);
  });

  host.on('agent_start', async (_evt, ctx) => {
    agentBusy = true;
    renderStatusStrip(ctx);
  });

  host.on('agent_end', async (_evt, ctx) => {
    agentBusy = false;
    renderStatusStrip(ctx);
  });

  host.on('before_agent_start', async (evt) => {
    if (!activeLevel || activeLevel === 'off') {
      if (evt?.systemPromptOptions?.sections) delete evt.systemPromptOptions.sections.edgelord;
      return;
    }
    const cwd = process.cwd();
    const cfg = readEdgelordConfig(cwd);
    const persona = (cfg && cfg.persona) || defaultPersona();
    const ensembleInfo = detectCrewEnsemble('edgelord', cwd, process.env);
    const parts = [formatEnsembleRules(rules(activeLevel, persona), ensembleInfo)];
    try {
      const projCtx = formatEdgelordContext(cwd, process.env, { includeCrew: ensembleInfo.isEnsembleLeader });
      if (projCtx) parts.push(projCtx);
    } catch {}
    try {
      const memCtx = formatCompactMemoryDigest(cwd, {}, process.env);
      if (memCtx) parts.push(memCtx);
    } catch {}
    const bundle = parts.join('\n\n');
    if (evt?.systemPromptOptions?.sections && typeof evt.systemPromptOptions.sections === 'object') {
      evt.systemPromptOptions.sections.edgelord = bundle;
      return;
    }
    if (Array.isArray(evt?.systemPrompt)) {
      return { systemPrompt: [...evt.systemPrompt, bundle] };
    }
    const prefix = evt?.systemPrompt ? `${evt.systemPrompt}\n\n` : '';
    return { systemPrompt: `${prefix}${bundle}` };
  });
}
