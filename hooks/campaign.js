'use strict';
// Single-owner .edgelord.json campaign store, cross-boundary bridge target selector from .neckbeard.json,
// strict censorship guard, 5-Character Crew peer discovery, and .rainmaker-inbox.jsonl breach logger.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const { execFileSync } = require('child_process');
const { normalizePersona, personaDisplayName, DEFAULT_PERSONA } = require('./lib');

const CREW_PEER_FILES = {
  rainmaker: '.rainmaker.json',
  propellerhead: '.propellerhead.json',
  neckbeard: '.neckbeard.json',
  hipster: '.hipster.json',
};
const RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl';
const SAFE_PATH = /^[\w.@+\/-]+$/;
const ALLOWED_SINKS = new Set([
  'http-in', 'cli-in', 'webhook-in', 'http-out', 'ci',
  'auth', 'sql', 'fs', 'proc', 'serde', 'crypto', 'env', 'ai',
]);
const ALLOWED_OUTCOMES = new Set(['blocked', 'breach', 'verified', 'bulletproof']);

// Universal censorship pattern: blocks URLs/URIs, IPv4, IPv6, UNC paths, emails, internal hostnames, absolute local paths, and real tokens.
const SENSITIVE_TEXT = /(?:(?:https?|wss?|ssh|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?):\/\/\S+|\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F:.]{0,15}\]|(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F:.]{0,24}|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F:.]{1,24}|\b(?:fe80|2001:0?db8|fc00|fd[0-9a-fA-F]{2}):[0-9a-fA-F:.]+|\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b|\\\\(?:\\\\)?[A-Za-z0-9_.-]+(?:\\+[A-Za-z0-9_.$+-]+)+|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[\w.+-]+@[\w-]+\.[\w.-]+\b|\b[\w-]+\.(?:internal|corp|local|lan|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b|\/(?:Users|home|private|var\/folders)\/\S+|[A-Za-z]:\\\S+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,})\b)/gi;

let atomicWriteNonce = 0;

function writeAtomicSync(targetFile, content, options) {
  const tmpFile = `${targetFile}.${process.pid}.${Date.now()}-${++atomicWriteNonce}.tmp`;
  fs.writeFileSync(tmpFile, content, options);
  fs.renameSync(tmpFile, targetFile);
}

function sanitizeText(str, maxLen = 160) {
  if (typeof str !== 'string') return '';
  return str
    .replace(SENSITIVE_TEXT, '[redacted]')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function sanitizeBoundaryTarget(entry) {
  if (typeof entry !== 'string') return '';
  const trimmed = entry.trim();
  if (!trimmed || SENSITIVE_TEXT.test(trimmed)) {
    SENSITIVE_TEXT.lastIndex = 0;
    return '';
  }
  SENSITIVE_TEXT.lastIndex = 0;
  const [rawFile, rawSinks] = trimmed.split('->');
  const norm = path.posix.normalize(String(rawFile || '').replace(/\\/g, '/').trim());
  if (!norm || norm === '.' || norm.startsWith('/') || norm.startsWith('..') || !SAFE_PATH.test(norm)) return '';
  if (/^(?:Users|home|private|var|tmp|etc)\//.test(norm)) return '';
  if (!rawSinks) return norm;
  const sinks = rawSinks.split(',').map((s) => s.trim()).filter((s) => ALLOWED_SINKS.has(s));
  return sinks.length ? `${norm}->${sinks.join(',')}` : norm;
}

function sanitizeCampaignItem(item, idx = 0) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
  const id = sanitizeText(String(item.id || `RT-${String(idx + 1).padStart(2, '0')}`), 32);
  const targetBoundary = sanitizeBoundaryTarget(String(item.targetBoundary || '')) || sanitizeText(String(item.targetBoundary || 'repo'), 80);
  const vector = sanitizeText(String(item.vector || ''), 180);
  if (!vector) return null;
  const rawOutcome = String(item.outcome || 'blocked').trim().toLowerCase();
  const outcome = ALLOWED_OUTCOMES.has(rawOutcome) ? (rawOutcome === 'bulletproof' || rawOutcome === 'verified' ? 'blocked' : rawOutcome) : 'blocked';
  const reproducer = sanitizeText(String(item.reproducer || 'node --test test/*.test.js'), 120);
  return {
    id,
    targetBoundary,
    vector,
    outcome,
    reproducer,
  };
}

function sanitizeEdgelordConfig(cfg = {}) {
  const rawCampaigns = Array.isArray(cfg.campaigns) ? cfg.campaigns : [];
  const campaigns = [];
  for (let i = 0; i < rawCampaigns.length && campaigns.length < 64; i++) {
    const clean = sanitizeCampaignItem(rawCampaigns[i], i);
    if (clean) campaigns.push(clean);
  }
  const breachCount = campaigns.filter((c) => c.outcome === 'breach').length;
  const blockedCount = campaigns.filter((c) => c.outcome === 'blocked').length;
  const toInt = (v, fallback) => {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
  };
  const out = {
    shared: cfg.shared !== false,
    persona: normalizePersona(cfg.persona) || DEFAULT_PERSONA,
    vectorsFired: Math.max(campaigns.length, toInt(cfg.vectorsFired, campaigns.length)),
    openBreaches: cfg.openBreaches !== undefined ? toInt(cfg.openBreaches, breachCount) : breachCount,
    blockedByShield: Math.max(blockedCount, toInt(cfg.blockedByShield, blockedCount)),
  };
  if (cfg.activeTarget) {
    const cleanTarget = sanitizeBoundaryTarget(String(cfg.activeTarget)) || sanitizeText(String(cfg.activeTarget), 80);
    if (cleanTarget) out.activeTarget = cleanTarget;
  }
  out.campaigns = campaigns;
  return out;
}

function checkEdgelordJson(rawText) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return 'invalid JSON in .edgelord.json';
  }
  const raw = String(rawText || '');
  SENSITIVE_TEXT.lastIndex = 0;
  const m = SENSITIVE_TEXT.exec(raw);
  SENSITIVE_TEXT.lastIndex = 0;
  if (m) {
    return `sensitive value or absolute path/URL ("${m[0].slice(0, 24)}...") in .edgelord.json. Store only sanitized repo-relative boundaries, hostile vector summaries, and local reproducer commands`;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return '.edgelord.json must be a JSON object';
  }
  return null;
}

function checkCrewStoreJson(rawText, fileName = '') {
  const s = String(rawText || '').trim();
  if (!s) return 'empty crew store file';
  SENSITIVE_TEXT.lastIndex = 0;
  if (SENSITIVE_TEXT.test(s)) {
    SENSITIVE_TEXT.lastIndex = 0;
    return 'contains a URL, internal hostname, IP address, email, or absolute local path';
  }
  SENSITIVE_TEXT.lastIndex = 0;
  if (String(fileName).endsWith('.jsonl')) {
    const lines = s.split('\n').map((l) => l.trim()).filter(Boolean);
    for (let i = 0; i < lines.length; i++) {
      let row;
      try { row = JSON.parse(lines[i]); } catch { return `invalid JSONL on line ${i + 1}`; }
      if (!row || typeof row !== 'object' || Array.isArray(row)) return `line ${i + 1} must be a JSON object`;
    }
    return null;
  }
  let parsed;
  try { parsed = JSON.parse(s); } catch { return 'invalid JSON'; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return 'root must be a JSON object';
  return null;
}

function localProjectFile(root = process.cwd(), env = process.env) {
  const base = env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  const key = createHash('sha256').update(path.resolve(root)).digest('hex').slice(0, 16);
  const name = path.basename(path.resolve(root)).replace(/[^\w.-]/g, '_') || 'project';
  return path.join(base, 'edgelord', 'projects', `${name}-${key}.json`);
}

function sharedProjectFile(root = process.cwd()) {
  return path.join(root, '.edgelord.json');
}

function setGitExclude(root, excluded) {
  try {
    const excludeFile = path.join(root, '.git', 'info', 'exclude');
    if (!fs.existsSync(path.dirname(excludeFile))) return;
    let current = '';
    try { current = fs.readFileSync(excludeFile, 'utf8'); } catch { /* empty */ }
    const lines = current.split('\n').filter((l) => l.trim() !== '.edgelord.json');
    if (excluded) lines.push('.edgelord.json');
    fs.writeFileSync(excludeFile, lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n');
  } catch { /* best-effort */ }
}

function readEdgelordConfig(root = process.cwd(), env = process.env) {
  const localFile = localProjectFile(root, env);
  const sharedFile = sharedProjectFile(root);
  try {
    if (fs.existsSync(localFile)) {
      const localCfg = sanitizeEdgelordConfig(JSON.parse(fs.readFileSync(localFile, 'utf8')));
      if (localCfg.shared === false) return localCfg;
    }
  } catch { /* fall through */ }
  try {
    if (fs.existsSync(sharedFile)) {
      return sanitizeEdgelordConfig(JSON.parse(fs.readFileSync(sharedFile, 'utf8')));
    }
  } catch { /* fall through */ }
  return null;
}

function writeEdgelordConfig(root = process.cwd(), patch = {}, env = process.env) {
  const existing = readEdgelordConfig(root, env) || {
    shared: true,
    persona: DEFAULT_PERSONA,
    vectorsFired: 0,
    openBreaches: 0,
    blockedByShield: 0,
    campaigns: [],
  };
  const merged = sanitizeEdgelordConfig({
    ...existing,
    ...patch,
    campaigns: patch.campaigns !== undefined ? patch.campaigns : existing.campaigns,
  });

  const localFile = localProjectFile(root, env);
  const sharedFile = sharedProjectFile(root);

  if (merged.shared === false) {
    fs.mkdirSync(path.dirname(localFile), { recursive: true, mode: 0o700 });
    writeAtomicSync(localFile, JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 });
    try { if (fs.existsSync(sharedFile)) fs.unlinkSync(sharedFile); } catch { /* ignore */ }
    try {
      execFileSync('git', ['rm', '--cached', '-f', '.edgelord.json'], { cwd: root, stdio: 'ignore', timeout: 1500 });
    } catch { /* not tracked */ }
    setGitExclude(root, true);
  } else {
    setGitExclude(root, false);
    writeAtomicSync(sharedFile, JSON.stringify(merged, null, 2) + '\n');
    try { if (fs.existsSync(localFile)) fs.unlinkSync(localFile); } catch { /* ignore */ }
  }
  return merged;
}

// Reads .neckbeard.json boundaries & architecture to automatically select high-priority [ext] -> [int] Cross-Boundary Bridge targets.
function selectBridgeTargets(root = process.cwd()) {
  const nbPath = path.join(root, '.neckbeard.json');
  const result = {
    load: '',
    bridges: [],
    ingress: [],
    internalSinks: [],
    flows: [],
  };
  if (!fs.existsSync(nbPath)) return result;
  try {
    const nb = JSON.parse(fs.readFileSync(nbPath, 'utf8'));
    if (nb && typeof nb.load === 'string') result.load = sanitizeText(nb.load, 120);
    const ext = (nb && nb.boundaries && nb.boundaries.external) || {};
    const int = (nb && nb.boundaries && nb.boundaries.internal) || {};

    const extFiles = new Map();
    for (const group of ['ingress', 'egress', 'supply']) {
      for (const entry of ext[group] || []) {
        const clean = sanitizeBoundaryTarget(entry);
        if (!clean) continue;
        if (group === 'ingress' && !result.ingress.includes(clean)) result.ingress.push(clean);
        const [file, sinks] = clean.split('->');
        if (!extFiles.has(file)) extFiles.set(file, new Set());
        for (const s of (sinks || '').split(',').filter(Boolean)) extFiles.get(file).add(s);
      }
    }

    const intFiles = new Map();
    for (const group of ['auth', 'data', 'exec', 'ai']) {
      for (const entry of int[group] || []) {
        const clean = sanitizeBoundaryTarget(entry);
        if (!clean) continue;
        if (!result.internalSinks.includes(clean)) result.internalSinks.push(clean);
        const [file, sinks] = clean.split('->');
        if (!intFiles.has(file)) intFiles.set(file, new Set());
        for (const s of (sinks || '').split(',').filter(Boolean)) intFiles.get(file).add(s);
      }
    }

    // Any file present in both external and internal boundaries is a high-priority [ext] -> [int] bridge.
    for (const [file, extSinks] of extFiles.entries()) {
      if (intFiles.has(file)) {
        const intSinks = intFiles.get(file);
        const combined = [...new Set([...extSinks, ...intSinks])].join(',');
        result.bridges.push(`${file}->${combined}`);
      }
    }

    if (nb && nb.architecture && Array.isArray(nb.architecture.flows)) {
      result.flows = nb.architecture.flows.map((f) => sanitizeText(String(f), 64)).filter(Boolean).slice(0, 12);
    }
  } catch { /* ignore malformed .neckbeard.json */ }
  return result;
}

// Appends a surviving red-team breach proposal to RainMaker's shared intake queue (.rainmaker-inbox.jsonl).
function appendRainmakerInboxBreach(root = process.cwd(), breach = {}) {
  const cleanSummary = sanitizeText(String(breach.summary || breach.vector || ''), 160);
  if (!cleanSummary) return null;
  const personaKey = normalizePersona(breach.persona) || DEFAULT_PERSONA;
  const record = {
    id: sanitizeText(String(breach.id || `el-${Date.now().toString(36)}`), 32),
    timestampIso: new Date().toISOString(),
    from: 'edgelord',
    persona: personaDisplayName(personaKey),
    kind: 'redteam-breach',
    boundary: sanitizeBoundaryTarget(String(breach.boundary || breach.targetBoundary || '')) || sanitizeText(String(breach.boundary || breach.targetBoundary || ''), 64),
    ePatch: sanitizeText(String(breach.ePatch || '15m (10 LOC)'), 48),
    summary: cleanSummary,
    status: 'pending',
  };
  const fp = path.join(root, RAINMAKER_INBOX_FILE);
  fs.appendFileSync(fp, JSON.stringify(record) + '\n', 'utf8');
  return record;
}

// Records a red-team/chaos campaign vector into .edgelord.json and automatically forwards breaches to .rainmaker-inbox.jsonl.
function recordCampaign(root = process.cwd(), campaign = {}, env = process.env) {
  const existing = readEdgelordConfig(root, env) || {
    shared: true,
    persona: DEFAULT_PERSONA,
    vectorsFired: 0,
    openBreaches: 0,
    blockedByShield: 0,
    campaigns: [],
  };
  const cleanItem = sanitizeCampaignItem(campaign, existing.campaigns.length);
  if (!cleanItem) return existing;

  const idx = existing.campaigns.findIndex((c) => c.id === cleanItem.id);
  const nextCampaigns = [...existing.campaigns];
  if (idx >= 0) nextCampaigns[idx] = cleanItem;
  else nextCampaigns.push(cleanItem);

  const isBreach = cleanItem.outcome === 'breach';
  const vectorsAdd = Math.max(1, Number(campaign.vectorsCount) || 1);
  const next = writeEdgelordConfig(root, {
    vectorsFired: (Number(existing.vectorsFired) || 0) + vectorsAdd,
    openBreaches: nextCampaigns.filter((c) => c.outcome === 'breach').length,
    blockedByShield: (Number(existing.blockedByShield) || 0) + (isBreach ? 0 : vectorsAdd),
    campaigns: nextCampaigns,
  }, env);

  if (isBreach && campaign.logToInbox !== false) {
    appendRainmakerInboxBreach(root, {
      id: `el-${cleanItem.id.toLowerCase()}`,
      persona: next.persona,
      targetBoundary: cleanItem.targetBoundary,
      ePatch: campaign.ePatch || '15m (10 LOC)',
      summary: `${cleanItem.targetBoundary}: ${cleanItem.vector}`,
    });
  }
  return next;
}

function readCrewPeerStores(root = process.cwd()) {
  const peers = {};
  for (const [key, relFile] of Object.entries(CREW_PEER_FILES)) {
    const fp = path.join(root, relFile);
    if (!fs.existsSync(fp)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) peers[key] = parsed;
    } catch { /* ignore malformed peer store */ }
  }
  const inboxPath = path.join(root, RAINMAKER_INBOX_FILE);
  let inboxPending = 0;
  let edgelordInboxCount = 0;
  if (fs.existsSync(inboxPath)) {
    try {
      const raw = fs.readFileSync(inboxPath, 'utf8');
      for (const line of raw.split('\n')) {
        const t = line.trim();
        if (!t.startsWith('{')) continue;
        try {
          const item = JSON.parse(t);
          if (!item.status || item.status === 'pending' || item.status === 'proposed') inboxPending++;
          if (item.from === 'edgelord') edgelordInboxCount++;
        } catch {}
      }
    } catch {}
  }
  return { peers, inboxPending, edgelordInboxCount };
}

function formatCrewContext(root = process.cwd()) {
  const { peers, inboxPending } = readCrewPeerStores(root);
  const parts = [];
  if (peers.rainmaker) {
    const rm = peers.rainmaker;
    const outcome = sanitizeText(String(rm.activeOutcome || rm.northStar || 'active'), 55);
    const cut = sanitizeText(String(Array.isArray(rm.cutline) ? rm.cutline.slice(0, 2).join(', ') : (rm.cutline || '')), 45);
    parts.push(`RainMaker(Val): ${outcome}${cut ? ` [cut: ${cut}]` : ''}${inboxPending > 0 ? ` (${inboxPending} inbox)` : ''}`);
  } else if (inboxPending > 0) {
    parts.push(`RainMaker Inbox: ${inboxPending} pending proposal(s)`);
  }
  if (peers.propellerhead) {
    const ph = peers.propellerhead;
    const inv = sanitizeText(String(Array.isArray(ph.invariants) && ph.invariants[0] ? (ph.invariants[0].rule || ph.invariants[0]) : (ph.activeInvariant || '')), 55);
    if (inv) parts.push(`PropellerHead(Danny): inv:${inv}`);
  }
  if (peers.neckbeard) {
    const nb = peers.neckbeard;
    const load = sanitizeText(String(nb.load || 'mapped'), 45);
    const bridges = nb.architecture && typeof nb.architecture.bridgeCount === 'number' ? ` (${nb.architecture.bridgeCount} bridges)` : '';
    parts.push(`NeckBeard(Larry): load:${load}${bridges}`);
  }
  if (peers.hipster) {
    const hp = peers.hipster;
    const ux = sanitizeText(String(hp.activeFlow || hp.glassStatus || 'armed'), 45);
    parts.push(`Hipster(Sammy): ${ux}`);
  }
  return parts.length > 0 ? `Crew Peers [active] ${parts.join(' | ')}`.slice(0, 240) : '';
}

function formatEdgelordContext(root = process.cwd(), env = process.env) {
  const cfg = readEdgelordConfig(root, env);
  const targets = selectBridgeTargets(root);
  const lines = [];

  if (cfg) {
    const pName = personaDisplayName(cfg.persona);
    const mode = cfg.shared === false ? 'local' : '.edgelord.json, shared';
    const targetInfo = cfg.activeTarget ? ` | activeTarget: ${cfg.activeTarget}` : '';
    lines.push(
      `EdgeLord Store (${mode} · ${pName}): ${cfg.vectorsFired} vectors fired · ${cfg.openBreaches} open breach(es) · ${cfg.blockedByShield} shield blocks${targetInfo}`
    );
  } else {
    lines.push('EdgeLord Store: uninitialized (run /edgelord target or record a campaign to create .edgelord.json)');
  }

  if (targets.bridges.length > 0) {
    lines.push(`Priority [ext]->[int] Bridges: ${targets.bridges.slice(0, 6).join(', ')}`);
  } else if (targets.ingress.length > 0 || targets.internalSinks.length > 0) {
    const combined = [...targets.ingress.slice(0, 3), ...targets.internalSinks.slice(0, 3)];
    lines.push(`Target Boundaries (.neckbeard.json): ${combined.join(', ')}`);
  }

  const crewLine = formatCrewContext(root);
  if (crewLine) lines.push(crewLine);
  return lines.join('\n');
}

module.exports = {
  CREW_PEER_FILES,
  RAINMAKER_INBOX_FILE,
  ALLOWED_SINKS,
  ALLOWED_OUTCOMES,
  sanitizeText,
  sanitizeBoundaryTarget,
  sanitizeCampaignItem,
  sanitizeEdgelordConfig,
  checkEdgelordJson,
  checkCrewStoreJson,
  localProjectFile,
  sharedProjectFile,
  readEdgelordConfig,
  writeEdgelordConfig,
  selectBridgeTargets,
  appendRainmakerInboxBreach,
  recordCampaign,
  readCrewPeerStores,
  formatCrewContext,
  formatEdgelordContext,
};
